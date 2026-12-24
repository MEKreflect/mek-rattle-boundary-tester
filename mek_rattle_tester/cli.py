"""Command-line interface for mek-rattle-boundary-tester."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from mek_rattle_tester.binary_ct import (
    DisasmAuditResult,
    audit_disassembly,
    compile_and_audit_c99,
)
from mek_rattle_tester.runtime_boundaries import PROBE_IDS, run_all_probes


def _read_undefined_symbols_if_obj(obj_path: str | None) -> list[str]:
    if not obj_path:
        return []
    import subprocess

    p = Path(obj_path)
    if not p.is_file():
        raise FileNotFoundError(f"Object file not found: {obj_path}")
    proc = subprocess.run(["nm", "-u", str(p)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"nm -u failed: {proc.stderr.strip()}")
    return [line.strip().split()[-1] for line in proc.stdout.splitlines() if line.strip()]


def _print_disasm_human(res: DisasmAuditResult, label: str) -> None:
    status = "PASS" if res.passed else "FAIL"
    print(f"[{status}] {label} | arch={res.arch} format={res.disasm_format} insns={res.instruction_count}")
    print(
        "  counts:"
        f" div={res.counts['div']}"
        f" fp={res.counts['fp']}"
        f" branch={res.counts['branch']}"
        f" alias_check={res.counts['alias_check']}"
        f" stack_spill={res.counts['stack_spill_alert']}"
        f" libm={res.counts['libm_symbol']}"
        f" dit_missing={res.counts['dit_missing']}"
        f" undecoded={res.counts['undecoded']}"
        f" dit_msr={res.dit_msr_count}"
    )
    for finding in res.findings[:12]:
        print(
            f"  - {finding.category} @ {finding.symbol} ({finding.address}): "
            f"{finding.instruction} :: {finding.detail}"
        )
    if len(res.findings) > 12:
        print(f"  ... ({len(res.findings) - 12} more findings omitted)")


def _print_boundaries_human(summary: dict[str, Any]) -> None:
    mode = summary["mode"]
    print(
        f"Runtime Boundary Probes (mode={mode}): "
        f"{summary['passed_count']}/{summary['total']} passed"
    )
    for item in summary["probes"]:
        pid = item["probe_id"]
        status = "PASS" if item["passed"] else "FAIL"
        if mode == "compare":
            n = item["naive"]
            g = item["guarded"]
            print(
                f"  [{status}] {pid} ({item['title']}): "
                f"naive_held={n['boundary_held']} ({n['refusal_code']}) -> "
                f"guarded_held={g['boundary_held']} ({g['refusal_code']})"
            )
        else:
            side = item[mode]
            print(
                f"  [{status}] {pid} ({side['title']}): "
                f"held={side['boundary_held']} code={side['refusal_code']} :: {side['summary']}"
            )


def _add_opt_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--opt",
        dest="opt_level",
        default="-O2",
        choices=["-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"],
        help="Clang optimization level (default: -O2)",
    )
    for opt in ("-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"):
        parser.add_argument(
            opt,
            dest="opt_level",
            action="store_const",
            const=opt,
            help=f"Alias for --opt {opt}",
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mek-rattle-tester",
        description=(
            "Audit compiled assembly/C99 for constant-time lowering invariants and "
            "run runtime tool-chain boundary probes where compile-time proofs stop."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    p_asm = sub.add_parser("check-asm", help="Audit an otool -tV or objdump -d disassembly file (or '-' for stdin)")
    p_asm.add_argument("asm_path", help="Path to disassembly text file, or '-' for stdin")
    p_asm.add_argument("--arch", default="auto", choices=["auto", "arm64", "x86_64"], help="Target ISA")
    p_asm.add_argument("--obj", default=None, help="Optional compiled object file to inspect undefined symbols with nm -u")
    p_asm.add_argument("--require-dit", action="store_true", help="Require balanced ARM64 PSTATE.DIT msr/isb brackets")
    p_asm.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_c99 = sub.add_parser("check-c99", help="Compile a C99 file in a temporary directory and audit its disassembly")
    p_c99.add_argument("c_path", help="Path to C99 source file")
    _add_opt_flags(p_c99)
    p_c99.add_argument("--target", default=None, help="Optional clang -target triple (e.g. x86_64-apple-darwin)")
    p_c99.add_argument("--clang", default="clang", help="Clang compiler binary (default: clang)")
    p_c99.add_argument("--require-dit", action="store_true", help="Require balanced ARM64 PSTATE.DIT msr/isb brackets")
    p_c99.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_bnd = sub.add_parser("run-boundaries", help="Run runtime boundary probes (RB-01..RB-04)")
    p_bnd.add_argument("--probe", default="all", choices=["all", *PROBE_IDS], help="Probe selector (default: all)")
    p_bnd.add_argument("--mode", default="compare", choices=["compare", "guarded", "naive"], help="Enforcement mode")
    p_bnd.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_all = sub.add_parser("run-all", help="Run C99 positive/negative CT fixture checks and all runtime boundary probes")
    _add_opt_flags(p_all)
    p_all.add_argument("--clang", default="clang", help="Clang compiler binary (default: clang)")
    p_all.add_argument(
        "--require-dit",
        action="store_true",
        help="Audit fixtures/c99/ct_pass_arm64_dit.c with balanced ARM64 PSTATE.DIT bracketing",
    )
    p_all.add_argument("--json", action="store_true", help="Emit structured JSON output")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.command:
        parser.print_help(sys.stderr)
        return 1

    try:
        if args.command == "check-asm":
            if args.asm_path == "-":
                text = sys.stdin.read()
            else:
                p = Path(args.asm_path)
                if not p.is_file():
                    raise FileNotFoundError(f"Disassembly file not found: {args.asm_path}")
                text = p.read_text(encoding="utf-8")
            ext_syms = _read_undefined_symbols_if_obj(args.obj)
            res = audit_disassembly(
                text,
                arch=args.arch,
                external_symbols=ext_syms,
                require_dit=args.require_dit,
            )
            if args.json:
                print(json.dumps(res.to_dict(), indent=2))
            else:
                _print_disasm_human(res, args.asm_path)
            return 0 if res.passed else 2

        if args.command == "check-c99":
            res, meta = compile_and_audit_c99(
                Path(args.c_path),
                opt_level=args.opt_level,
                clang_bin=args.clang,
                target=args.target,
                require_dit=args.require_dit,
            )
            if args.json:
                payload = {"compile": meta, "audit": res.to_dict()}
                print(json.dumps(payload, indent=2))
            else:
                _print_disasm_human(res, f"{args.c_path} ({args.opt_level})")
            return 0 if res.passed else 2

        if args.command == "run-boundaries":
            summary = run_all_probes(probe_filter=args.probe, mode=args.mode)
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                _print_boundaries_human(summary)
            return 0 if summary["all_passed"] else 2

        if args.command == "run-all":
            repo_root = Path(__file__).resolve().parent.parent
            pass_c = (
                repo_root / "fixtures" / "c99" / "ct_pass_arm64_dit.c"
                if args.require_dit
                else repo_root / "fixtures" / "c99" / "ct_pass.c"
            )
            fail_c = repo_root / "fixtures" / "c99" / "ct_fail_div_branch.c"
            pass_res, pass_meta = compile_and_audit_c99(
                pass_c,
                opt_level=args.opt_level,
                clang_bin=args.clang,
                require_dit=args.require_dit,
            )
            fail_res, fail_meta = compile_and_audit_c99(
                fail_c,
                opt_level=args.opt_level,
                clang_bin=args.clang,
                require_dit=False,
            )
            bnd_summary = run_all_probes(probe_filter="all", mode="compare")
            negative_caught = not fail_res.passed
            all_ok = pass_res.passed and negative_caught and bnd_summary["all_passed"]
            if args.json:
                print(
                    json.dumps(
                        {
                            "all_passed": all_ok,
                            "ct_pass": {"compile": pass_meta, "audit": pass_res.to_dict()},
                            "ct_fail_negative_control": {
                                "caught": negative_caught,
                                "compile": fail_meta,
                                "audit": fail_res.to_dict(),
                            },
                            "runtime_boundaries": bnd_summary,
                        },
                        indent=2,
                    )
                )
            else:
                _print_disasm_human(pass_res, f"{pass_c.name} ({args.opt_level})")
                neg_label = "CAUGHT" if negative_caught else "MISSED"
                print(
                    f"[{neg_label}] {fail_c.name} negative control | "
                    f"div={fail_res.counts['div']} branch={fail_res.counts['branch']}"
                )
                _print_boundaries_human(bnd_summary)
            return 0 if all_ok else 2

    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 1
