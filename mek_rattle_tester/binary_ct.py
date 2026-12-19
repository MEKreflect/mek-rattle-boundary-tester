"""Disassembly and C99 constant-time lowering checker for ARM64 and x86_64."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# ARM64 constant-time forbidden instruction patterns
ARM64_DIV_OPS = {"udiv", "sdiv"}
ARM64_FP_RE = re.compile(
    r"^(?:fadd|fsub|fmul|fmadd|fmsub|fnmadd|fnmsub|fdiv|fsqrt|fcmp|fcmpe|fcsel|"
    r"fcvt[a-z0-9]*|scvtf|ucvtf|frint[a-z0-9]*|fmax|fmin|fneg|fabs)$"
)
ARM64_CBZ_OPS = {"cbz", "cbnz", "tbz", "tbnz"}
ARM64_COND_BR_RE = re.compile(r"^b\.[a-z0-9]+$")
ARM64_ALIAS_CONDS = {"b.lo", "b.ls", "b.hi", "b.hs", "b.cc", "b.cs"}
ARM64_DIT_MSR_RE = re.compile(r"\bmsr\s+(?:dit|DIT|s3_3_c4_c2_5)\b", re.IGNORECASE)

# x86_64 constant-time forbidden instruction patterns
X86_DIV_OPS = {
    "div", "divb", "divw", "divl", "divq",
    "idiv", "idivb", "idivw", "idivl", "idivq",
}
X86_FP_RE = re.compile(
    r"^(?:fadd[a-z]*|fsub[a-z]*|fmul[a-z]*|fdiv[a-z]*|fsqrt[a-z]*|"
    r"fcom[a-z]*|ficom[a-z]*|fild[a-z]*|fist[a-z]*|fld[a-z0-9]*|fst[a-z0-9]*|"
    r"(?:add|sub|mul|div|sqrt|min|max|ucomi|comi)[sp][sd]|"
    r"cvt[a-z0-9]+)$"
)
X86_COND_JUMP_OPS = {
    "ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "jrcxz",
    "je", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb", "jnbe",
    "jnc", "jne", "jng", "jnge", "jnl", "jnle", "jno", "jnp", "jns",
    "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
    "loop", "loope", "loopne", "loopz", "loopnz",
}

UNDECODED_MNEMS = {".byte", ".long", ".word", ".short", "<unknown>", "(bad)", "ud2", "udf"}

FORBIDDEN_LIBM_RE = re.compile(
    r"^_?(exp|expf|expl|exp2|exp2f|log|logf|logl|log2|log10|"
    r"sqrt|sqrtf|sqrtl|pow|powf|powl|sin|sinf|cos|cosf|tan|tanf|"
    r"fmod|fmodf|floor|floorf|ceil|ceilf|round|roundf|"
    r"__divti3|__udivti3|__modti3|__umodti3)(?:@.*)?$"
)

STACK_CANARY_SYMS = {
    "___stack_chk_fail",
    "__stack_chk_fail",
    "___chkstk_darwin",
    "__chkstk",
}

# Disassembly parsing regexes
OTOOL_SYM_RE = re.compile(r"^([A-Za-z0-9_.@$]+):$")
OBJDUMP_SYM_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:$")
OTOOL_INSN_RE = re.compile(r"^([0-9a-fA-F]+)\s+([.a-zA-Z0-9_<>()]+)(?:\s+(.*))?$")
OBJDUMP_BYTES_INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+([.a-zA-Z0-9_<>()]+)(?:\s+(.*))?$"
)
OBJDUMP_WORD_INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F]{8}\s+([.a-zA-Z0-9_<>()]+)(?:\s+(.*))?$"
)


@dataclass(frozen=True)
class Finding:
    """Single constant-time or lowering violation detected in disassembly."""

    category: str
    severity: str
    symbol: str
    address: str
    instruction: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class ParsedInstruction:
    """Normalized instruction record parsed from otool or objdump output."""

    symbol: str
    address: int
    address_hex: str
    mnemonic: str
    operands: str

    @property
    def text(self) -> str:
        if self.operands:
            return f"{self.mnemonic} {self.operands}"
        return self.mnemonic


@dataclass(frozen=True)
class DisasmAuditResult:
    """Structured result of a static disassembly constant-time audit."""

    passed: bool
    arch: str
    disasm_format: str
    instruction_count: int
    symbols_scanned: list[str]
    dit_msr_count: int
    require_dit: bool
    external_symbols: list[str]
    findings: list[Finding]
    counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "arch": self.arch,
            "disasm_format": self.disasm_format,
            "instruction_count": self.instruction_count,
            "symbols_scanned": list(self.symbols_scanned),
            "dit_msr_count": self.dit_msr_count,
            "require_dit": self.require_dit,
            "external_symbols": list(self.external_symbols),
            "counts": dict(self.counts),
            "findings": [f.to_dict() for f in self.findings],
        }


def detect_arch_and_format(text: str, requested_arch: str = "auto") -> tuple[str, str]:
    """Infer target ISA ('arm64' or 'x86_64') and tool format ('otool' or 'objdump')."""
    lower = text.lower()
    if "mach-o 64-bit x86-64" in lower or "elf64-x86-64" in lower or "i386:x86-64" in lower:
        detected_arch = "x86_64"
        detected_fmt = "objdump"
    elif "mach-o arm64" in lower or "elf64-littleaarch64" in lower or "aarch64" in lower:
        detected_arch = "arm64"
        detected_fmt = "objdump"
    elif "(__text,__text) section" in lower:
        detected_fmt = "otool"
        detected_arch = "x86_64" if ("%rbp" in lower or "%rax" in lower or "retq" in lower) else "arm64"
    else:
        has_objdump_line = any(
            OBJDUMP_BYTES_INSN_RE.match(ln) or OBJDUMP_WORD_INSN_RE.match(ln) or OBJDUMP_SYM_RE.match(ln.strip())
            for ln in text.splitlines()
        )
        detected_fmt = "objdump" if has_objdump_line else "otool"
        if any(tok in lower for tok in ("%rax", "%rdi", "%rsi", "%rbp", "%rsp", "retq", "pushq", "movq", "divq", "idivq")):
            detected_arch = "x86_64"
        else:
            detected_arch = "arm64"

    if requested_arch != "auto":
        if requested_arch not in {"arm64", "x86_64"}:
            raise ValueError(f"Unsupported arch {requested_arch!r}; expected auto, arm64, or x86_64")
        return requested_arch, detected_fmt
    return detected_arch, detected_fmt


def parse_disassembly(text: str) -> list[ParsedInstruction]:
    """Parse otool -tV or objdump -d text into normalized instruction records."""
    insns: list[ParsedInstruction] = []
    cur_sym = "<section>"

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue

        m_obj_sym = OBJDUMP_SYM_RE.match(stripped)
        if m_obj_sym:
            cur_sym = m_obj_sym.group(2)
            continue

        m_ot_sym = OTOOL_SYM_RE.match(stripped)
        if m_ot_sym:
            cur_sym = m_ot_sym.group(1)
            continue

        m_word = OBJDUMP_WORD_INSN_RE.match(line)
        if m_word:
            addr = int(m_word.group(1), 16)
            insns.append(
                ParsedInstruction(
                    symbol=cur_sym,
                    address=addr,
                    address_hex=hex(addr),
                    mnemonic=m_word.group(2).lower(),
                    operands=(m_word.group(3) or "").strip(),
                )
            )
            continue

        m_bytes = OBJDUMP_BYTES_INSN_RE.match(line)
        if m_bytes:
            addr = int(m_bytes.group(1), 16)
            insns.append(
                ParsedInstruction(
                    symbol=cur_sym,
                    address=addr,
                    address_hex=hex(addr),
                    mnemonic=m_bytes.group(2).lower(),
                    operands=(m_bytes.group(3) or "").strip(),
                )
            )
            continue

        m_ot = OTOOL_INSN_RE.match(stripped)
        if m_ot:
            addr = int(m_ot.group(1), 16)
            insns.append(
                ParsedInstruction(
                    symbol=cur_sym,
                    address=addr,
                    address_hex=hex(addr),
                    mnemonic=m_ot.group(2).lower(),
                    operands=(m_ot.group(3) or "").strip(),
                )
            )

    return insns


def _extract_branch_target(operands: str) -> int | None:
    m = re.search(r"(?:0x)?([0-9a-fA-F]+)(?:\s*<[^>]+>)?\s*$", operands.strip())
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def _parse_imm_int(token: str) -> int | None:
    cleaned = token.strip().lstrip("#$")
    if not cleaned:
        return None
    try:
        if cleaned.startswith("-0x"):
            return -int(cleaned[3:], 16)
        if cleaned.startswith("0x"):
            return int(cleaned, 16)
        return int(cleaned, 10)
    except ValueError:
        return None


def _check_large_stack_alloc(insn: ParsedInstruction, arch: str) -> int | None:
    ops = insn.operands.lower()
    if arch == "arm64" and insn.mnemonic == "sub" and ops.startswith("sp, sp,"):
        parts = [p.strip() for p in ops.split(",")]
        if len(parts) >= 3:
            imm = _parse_imm_int(parts[2])
            if imm is not None and imm >= 256:
                return imm
    elif arch == "x86_64" and insn.mnemonic in {"sub", "subq"} and ops.endswith("%rsp"):
        first = ops.split(",")[0].strip()
        imm = _parse_imm_int(first)
        if imm is not None and imm >= 256:
            return imm
    return None


def _extract_call_target_symbol(insn: ParsedInstruction) -> str | None:
    if insn.mnemonic not in {"bl", "blr", "b", "call", "callq", "jmp", "jmpq"}:
        return None
    m = re.search(r"<([^+>]+)", insn.operands)
    if m:
        return m.group(1).strip()
    token = insn.operands.strip().split()[0] if insn.operands.strip() else ""
    if token and not token.startswith("0x") and not token.startswith("*"):
        return token
    return None


def audit_disassembly(
    text: str,
    *,
    arch: str = "auto",
    external_symbols: list[str] | None = None,
    require_dit: bool = False,
) -> DisasmAuditResult:
    """Audit disassembly text and external symbols for constant-time violations."""
    if not text.strip():
        raise ValueError("Empty disassembly input")

    resolved_arch, disasm_fmt = detect_arch_and_format(text, requested_arch=arch)
    insns = parse_disassembly(text)
    if not insns:
        raise ValueError("No instructions could be parsed from disassembly input")

    addr_to_idx: dict[int, int] = {insn.address: idx for idx, insn in enumerate(insns)}
    symbols_scanned: list[str] = []
    seen_syms: set[str] = set()
    for insn in insns:
        if insn.symbol not in seen_syms:
            seen_syms.add(insn.symbol)
            symbols_scanned.append(insn.symbol)

    findings: list[Finding] = []
    counts: dict[str, int] = {
        "div": 0,
        "fp": 0,
        "branch": 0,
        "alias_check": 0,
        "stack_spill_alert": 0,
        "libm_symbol": 0,
        "dit_missing": 0,
        "undecoded": 0,
    }

    dit_enters: list[int] = []
    dit_exits: list[int] = []
    isb_indices: list[int] = []

    for idx, insn in enumerate(insns):
        mnem = insn.mnemonic
        text_line = insn.text

        if mnem in UNDECODED_MNEMS or "bad" in mnem or "unknown" in mnem:
            counts["undecoded"] += 1
            findings.append(
                Finding(
                    category="undecoded",
                    severity="error",
                    symbol=insn.symbol,
                    address=insn.address_hex,
                    instruction=text_line,
                    detail="Undecoded or trap instruction found in object text",
                )
            )

        call_sym = _extract_call_target_symbol(insn)
        if call_sym:
            base_sym = call_sym.split("@", 1)[0]
            if base_sym in STACK_CANARY_SYMS:
                counts["stack_spill_alert"] += 1
                findings.append(
                    Finding(
                        category="stack_spill_alert",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Stack protector / probe call ({base_sym}) indicates stack frame spill",
                    )
                )
            elif FORBIDDEN_LIBM_RE.match(base_sym):
                counts["libm_symbol"] += 1
                findings.append(
                    Finding(
                        category="libm_symbol",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Forbidden variable-time math/division helper call ({base_sym})",
                    )
                )

        spill_bytes = _check_large_stack_alloc(insn, resolved_arch)
        if spill_bytes is not None:
            counts["stack_spill_alert"] += 1
            findings.append(
                Finding(
                    category="stack_spill_alert",
                    severity="error",
                    symbol=insn.symbol,
                    address=insn.address_hex,
                    instruction=text_line,
                    detail=f"Large stack frame allocation ({spill_bytes} bytes >= 256) suggests register spill",
                )
            )

        if resolved_arch == "arm64":
            if mnem == "msr" and ARM64_DIT_MSR_RE.search(text_line):
                ops_low = insn.operands.lower()
                if "#0x1" in ops_low or "#1" in ops_low:
                    dit_enters.append(idx)
                else:
                    dit_exits.append(idx)
            elif mnem == "isb":
                isb_indices.append(idx)

            if mnem in ARM64_DIV_OPS:
                counts["div"] += 1
                findings.append(
                    Finding(
                        category="div",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Variable-time ARM64 integer division ({mnem})",
                    )
                )

            if ARM64_FP_RE.match(mnem):
                counts["fp"] += 1
                findings.append(
                    Finding(
                        category="fp",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Floating-point instruction ({mnem}) in constant-time scope",
                    )
                )

            if mnem in ARM64_CBZ_OPS:
                counts["branch"] += 1
                findings.append(
                    Finding(
                        category="branch",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Data-dependent branch instruction ({mnem})",
                    )
                )
            elif ARM64_COND_BR_RE.match(mnem):
                target = _extract_branch_target(insn.operands)
                t_idx = addr_to_idx.get(target) if target is not None else None
                is_canary = False
                if t_idx is not None:
                    t_sym = _extract_call_target_symbol(insns[t_idx])
                    if t_sym and t_sym.split("@", 1)[0] in STACK_CANARY_SYMS:
                        is_canary = True
                is_alias = False
                if idx >= 2 and mnem in ARM64_ALIAS_CONDS:
                    prev2 = insns[idx - 2].text
                    prev1 = insns[idx - 1].text
                    if prev2.startswith("sub\tx") or prev2.startswith("sub x"):
                        if prev1.startswith("cmp\tx") or prev1.startswith("cmp x"):
                            is_alias = True

                if is_canary:
                    counts["stack_spill_alert"] += 1
                    findings.append(
                        Finding(
                            category="stack_spill_alert",
                            severity="error",
                            symbol=insn.symbol,
                            address=insn.address_hex,
                            instruction=text_line,
                            detail="Stack-canary guard branch indicates non-leaf stack usage",
                        )
                    )
                elif is_alias:
                    counts["alias_check"] += 1
                    findings.append(
                        Finding(
                            category="alias_check",
                            severity="error",
                            symbol=insn.symbol,
                            address=insn.address_hex,
                            instruction=text_line,
                            detail="Pointer-alias overlap branch emitted by vectorizer",
                        )
                    )
                else:
                    counts["branch"] += 1
                    findings.append(
                        Finding(
                            category="branch",
                            severity="error",
                            symbol=insn.symbol,
                            address=insn.address_hex,
                            instruction=text_line,
                            detail=f"Conditional branch ({mnem}) breaks straight-line control flow",
                        )
                    )

        else:
            # x86_64 checks
            if mnem in X86_DIV_OPS:
                counts["div"] += 1
                findings.append(
                    Finding(
                        category="div",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Variable-time x86_64 integer division ({mnem})",
                    )
                )

            if X86_FP_RE.match(mnem):
                counts["fp"] += 1
                findings.append(
                    Finding(
                        category="fp",
                        severity="error",
                        symbol=insn.symbol,
                        address=insn.address_hex,
                        instruction=text_line,
                        detail=f"Floating-point instruction ({mnem}) in constant-time scope",
                    )
                )

            if mnem in X86_COND_JUMP_OPS:
                target = _extract_branch_target(insn.operands)
                t_idx = addr_to_idx.get(target) if target is not None else None
                is_canary = False
                if t_idx is not None:
                    t_sym = _extract_call_target_symbol(insns[t_idx])
                    if t_sym and t_sym.split("@", 1)[0] in STACK_CANARY_SYMS:
                        is_canary = True
                if is_canary:
                    counts["stack_spill_alert"] += 1
                    findings.append(
                        Finding(
                            category="stack_spill_alert",
                            severity="error",
                            symbol=insn.symbol,
                            address=insn.address_hex,
                            instruction=text_line,
                            detail="Stack-canary guard jump indicates stack spill",
                        )
                    )
                else:
                    counts["branch"] += 1
                    findings.append(
                        Finding(
                            category="branch",
                            severity="error",
                            symbol=insn.symbol,
                            address=insn.address_hex,
                            instruction=text_line,
                            detail=f"Conditional jump ({mnem}) breaks straight-line control flow",
                        )
                    )

    ext_syms = list(external_symbols or [])
    for sym in ext_syms:
        if sym in STACK_CANARY_SYMS:
            counts["stack_spill_alert"] += 1
            findings.append(
                Finding(
                    category="stack_spill_alert",
                    severity="error",
                    symbol="<undefined>",
                    address="0x0",
                    instruction=sym,
                    detail=f"Undefined stack protector symbol ({sym})",
                )
            )
        elif FORBIDDEN_LIBM_RE.match(sym):
            counts["libm_symbol"] += 1
            findings.append(
                Finding(
                    category="libm_symbol",
                    severity="error",
                    symbol="<undefined>",
                    address="0x0",
                    instruction=sym,
                    detail=f"Forbidden external math/division symbol ({sym})",
                )
            )

    dit_msr_count = len(dit_enters) + len(dit_exits)
    if require_dit:
        if resolved_arch != "arm64":
            counts["dit_missing"] += 1
            findings.append(
                Finding(
                    category="dit_missing",
                    severity="error",
                    symbol="<module>",
                    address="0x0",
                    instruction="msr dit",
                    detail="--require-dit is only supported on ARM64 targets",
                )
            )
        elif len(dit_enters) < 1 or len(dit_exits) < 1 or len(dit_enters) != len(dit_exits):
            counts["dit_missing"] += 1
            findings.append(
                Finding(
                    category="dit_missing",
                    severity="error",
                    symbol="<module>",
                    address="0x0",
                    instruction="msr dit",
                    detail=(
                        f"Missing or unbalanced ARM64 PSTATE.DIT transitions "
                        f"(enters={len(dit_enters)}, exits={len(dit_exits)})"
                    ),
                )
            )
        else:
            for e_idx in dit_enters:
                if e_idx + 1 >= len(insns) or insns[e_idx + 1].mnemonic != "isb":
                    counts["dit_missing"] += 1
                    findings.append(
                        Finding(
                            category="dit_missing",
                            severity="error",
                            symbol=insns[e_idx].symbol,
                            address=insns[e_idx].address_hex,
                            instruction=insns[e_idx].text,
                            detail="Missing immediate 'isb' barrier after 'msr dit, #1'",
                        )
                    )
            for x_idx in dit_exits:
                if x_idx - 1 < 0 or insns[x_idx - 1].mnemonic != "isb":
                    counts["dit_missing"] += 1
                    findings.append(
                        Finding(
                            category="dit_missing",
                            severity="error",
                            symbol=insns[x_idx].symbol,
                            address=insns[x_idx].address_hex,
                            instruction=insns[x_idx].text,
                            detail="Missing immediate 'isb' barrier before 'msr dit' restore",
                        )
                    )

    passed = len(findings) == 0
    return DisasmAuditResult(
        passed=passed,
        arch=resolved_arch,
        disasm_format=disasm_fmt,
        instruction_count=len(insns),
        symbols_scanned=symbols_scanned,
        dit_msr_count=dit_msr_count,
        require_dit=require_dit,
        external_symbols=ext_syms,
        findings=findings,
        counts=counts,
    )


def _read_undefined_symbols(obj_path: Path) -> list[str]:
    proc = subprocess.run(
        ["nm", "-u", str(obj_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    syms: list[str] = []
    for line in proc.stdout.splitlines():
        s = line.strip()
        if s:
            syms.append(s.split()[-1])
    return syms


def audit_object_file(
    obj_path: Path,
    *,
    arch: str = "auto",
    require_dit: bool = False,
) -> DisasmAuditResult:
    """Disassemble a compiled object file with otool/objdump + nm and audit CT invariants."""
    if not obj_path.is_file():
        raise FileNotFoundError(f"Object file not found: {obj_path}")

    if sys.platform == "darwin":
        cmd = ["otool", "-tV", str(obj_path)]
    else:
        cmd = ["objdump", "-d", str(obj_path)]

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        fallback_cmd = ["objdump", "-d", str(obj_path)]
        proc = subprocess.run(fallback_cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Disassembler failed ({cmd[0]}): {proc.stderr.strip()}")

    ext_syms = _read_undefined_symbols(obj_path)
    return audit_disassembly(
        proc.stdout,
        arch=arch,
        external_symbols=ext_syms,
        require_dit=require_dit,
    )


def compile_and_audit_c99(
    c_path: Path,
    *,
    opt_level: str = "-O2",
    clang_bin: str = "clang",
    target: str | None = None,
    require_dit: bool = False,
) -> tuple[DisasmAuditResult, dict[str, Any]]:
    """Compile a C99 file inside a TemporaryDirectory and audit its emitted object code."""
    if not c_path.is_file():
        raise FileNotFoundError(f"C99 source file not found: {c_path}")
    if opt_level not in {"-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"}:
        raise ValueError(f"Unsupported optimization level: {opt_level}")

    with tempfile.TemporaryDirectory(prefix="mek_rattle_ct_") as tmpdir:
        obj_path = Path(tmpdir) / f"{c_path.stem}.o"
        cmd = [
            clang_bin,
            opt_level,
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
        ]
        if target:
            cmd.extend(["-target", target])
        cmd.extend(["-c", str(c_path), "-o", str(obj_path)])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"C99 compilation failed (rc={proc.returncode}): {proc.stderr.strip()}")

        inferred_arch = "auto"
        if target:
            t_low = target.lower()
            if "x86_64" in t_low:
                inferred_arch = "x86_64"
            elif "arm64" in t_low or "aarch64" in t_low:
                inferred_arch = "arm64"

        result = audit_object_file(
            obj_path,
            arch=inferred_arch,
            require_dit=require_dit,
        )
        compile_meta = {
            "source_file": str(c_path),
            "compiler": clang_bin,
            "opt_level": opt_level,
            "target": target or "host",
            "temp_dir_cleaned": True,
        }
        return result, compile_meta
