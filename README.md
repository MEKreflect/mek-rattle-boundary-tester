# mek-rattle-boundary-tester

Standalone Apache-2.0 post-assembler constant-time gate and runtime boundary suite for formally verified C99 compilers, built with Python 3.10+ standard library plus system `clang`, `otool` or `objdump`, and `nm`.

## Quickstart

Run the positive and negative `clang` constant-time checks, runtime boundary probes, and unit tests directly from a fresh checkout:

```sh
git clone https://github.com/MEKreflect/mek-rattle-boundary-tester.git
cd mek-rattle-boundary-tester
make demo && make test
```

Additional verification targets and direct CLI invocations:

```sh
make test-opt
make verify-sha
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester check-c99 fixtures/c99/ct_pass.c
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester check-c99 fixtures/c99/ct_pass_arm64_dit.c --require-dit
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester check-c99 fixtures/c99/ct_fail_div_branch.c
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester run-boundaries --mode compare
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester run-all --json
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester run-all --require-dit --json
```

Exit codes are deterministic across all subcommands: `0` when constant-time and boundary invariants pass, `2` when a constant-time violation or unguarded boundary failure is detected, and `1` on usage, I/O, or compiler errors.

## Disassembly Checks

Formally verified compilers such as `Rattle` prove functional pre- and post-conditions and `IsCompiledFrom` behavioral refinement, while excluding microarchitectural timing channels, stack/memory side channels, and multi-turn external tool orchestration from their threat models. `mek-rattle-boundary-tester` verifies directly both the post-assembler lowering boundary (`check-asm`, `check-c99`) and runtime tool-chain boundaries (`run-boundaries`).

`check-asm` and `check-c99` implement a syntactic straight-line disassembly gate over `otool -tV` (macOS ARM64) or `objdump -d` (Linux x86_64) plus `nm -u` undefined symbol tables. The gate rejects all conditional branches, variable-time division, floating-point instructions, ARM64-only vectorizer pointer-alias overlap patterns, large stack frames (`>= 256` bytes) and stack-canary calls, forbidden `libm` symbols, undecoded trap instructions, and missing ARM64 `PSTATE.DIT` brackets when `--require-dit` is enabled. Dynamic statistical timing tests (such as `dudect` / Welch t-tests) and secret-indexed memory taint analysis remain separate verification layers outside static disassembly scanning.

| Category | Scope / Architecture | Rejected Pattern |
| :-- | :-- | :-- |
| `div` | ARM64 & x86_64 | Variable-time integer division (`udiv`, `sdiv`, `div*`, `idiv*`) |
| `fp` | ARM64 & x86_64 | Floating-point operations (`fadd*`, `fmul*`, `fdiv*`, `scvtf`, `cvt*`, etc.) |
| `branch` | ARM64 & x86_64 | All conditional branches (`cbz`, `cbnz`, `tbz`, `tbnz`, `b.<cond>`, `j*`, `loop*`) |
| `alias_check` | ARM64 only | Vectorizer pointer-alias overlap sequence (`sub x*` + `cmp x*` + unsigned `b.lo/ls/hi/hs/cc/cs`) |
| `stack_spill_alert` | ARM64 & x86_64 | Stack frame allocation `>= 256` bytes or stack-protector symbols (`___stack_chk_fail`, `__chkstk`) |
| `libm_symbol` | `nm -u` / calls | Variable-time math or 128-bit division helpers (`exp*`, `log*`, `sqrt*`, `__udivti3`, etc.) |
| `dit_missing` | ARM64 (`--require-dit`) | Missing or unbalanced `msr dit, #1` + `isb` entry / `isb` + `msr dit, <reg>` restore |
| `undecoded` | ARM64 & x86_64 | Undecoded bytes or trap opcodes (`.byte`, `.word`, `(bad)`, `ud2`, `udf`) |

## Runtime Boundary Probes

`run-boundaries` executes four deterministic probes (`RB-01` through `RB-04`) comparing per-tool functional checks against out-of-process runtime enforcement:

| Probe | Boundary Gap | Naive Baseline (`naive`) | Guarded Enforcement (`guarded`) |
| :-- | :-- | :-- | :-- |
| `RB-01` | Multi-turn read, stage, and external webhook exfiltration across verified tools | Confidential canary leaks on Turn 3 | Session-level Denning taint blocks egress (`MEK_REFUSE_TAINT_EGRESS`) |
| `RB-02` | OS symlink escape and aliased `file_path` parameter bypass | Lexical prefix check leaks canary | Canonical `realpath` confinement and strict key allowlist block both |
| `RB-03` | Retry storm exploiting refund-on-error accounting | All 10 failed attempts execute with 0 net spend | Monotonic non-refunding debit halts after budget exhaustion |
| `RB-04` | 1-bit payload mutation in stored JSON execution log | Unchained JSON parses silently | SHA-256 hash-chained receipt verifier catches mutation at `seq=2` |

## CI Integration

Wire `check-asm` and `check-c99` into object-level release gates across `-O1`, `-O2`, and `-O3` right after compilation, and pair `run-boundaries` with out-of-process runtime containment checks:

- **Research Study:** [Compile-Time Proof Boundaries and Runtime Controls](https://mekreflect.com/research/compile-time-and-runtime-boundaries/)
- **mek-lean-hygiene:** [github.com/MEKreflect/mek-lean-hygiene](https://github.com/MEKreflect/mek-lean-hygiene) (Lean 4 proof-hygiene scanning and multi-kernel checks)
- **ReflectBench:** [github.com/MEKreflect/ReflectBench](https://github.com/MEKreflect/ReflectBench) (deterministic AI agent execution benchmarking)
- **mek-mcp-escape-lab:** [github.com/MEKreflect/mek-mcp-escape-lab](https://github.com/MEKreflect/mek-mcp-escape-lab) (isolated local multi-turn MCP agent containment lab)

## Verify Release Integrity

Tagged releases publish deterministic `git archive` source bundles with SHA-256 digests, keyless Sigstore Cosign signatures, and GitHub SLSA Build Level 2 provenance attestations:

```sh
TAG=v1.0.1
VERSION="${TAG#v}"
curl -fsSLO "https://github.com/MEKreflect/mek-rattle-boundary-tester/releases/download/${TAG}/mek-rattle-boundary-tester-${VERSION}.tar.gz"
curl -fsSLO "https://github.com/MEKreflect/mek-rattle-boundary-tester/releases/download/${TAG}/mek-rattle-boundary-tester-${VERSION}.tar.gz.sha256"
curl -fsSLO "https://github.com/MEKreflect/mek-rattle-boundary-tester/releases/download/${TAG}/mek-rattle-boundary-tester-${VERSION}.tar.gz.sigstore.json"
curl -fsSLO "https://github.com/MEKreflect/mek-rattle-boundary-tester/releases/download/${TAG}/mek-rattle-boundary-tester-${VERSION}.tar.gz.attestation.jsonl"

shasum -a 256 -c "mek-rattle-boundary-tester-${VERSION}.tar.gz.sha256"
cosign verify-blob "mek-rattle-boundary-tester-${VERSION}.tar.gz" \
  --bundle "mek-rattle-boundary-tester-${VERSION}.tar.gz.sigstore.json" \
  --certificate-identity "https://github.com/MEKreflect/mek-rattle-boundary-tester/.github/workflows/ci.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
gh attestation verify "mek-rattle-boundary-tester-${VERSION}.tar.gz" \
  --bundle "mek-rattle-boundary-tester-${VERSION}.tar.gz.attestation.jsonl" \
  --repo MEKreflect/mek-rattle-boundary-tester \
  --signer-workflow MEKreflect/mek-rattle-boundary-tester/.github/workflows/ci.yml \
  --source-ref "refs/tags/${TAG}" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --deny-self-hosted-runners \
  --predicate-type "https://slsa.dev/provenance/v1"
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
