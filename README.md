# mek-rattle-boundary-tester

Standalone Apache-2.0 companion tester for Anthropic `Rattle`-class verified compilers, combining compiled disassembly constant-time checks with runnable runtime boundary probes.

## 1. What It Is

`mek-rattle-boundary-tester` is a zero-dependency Python CLI and library (`Python 3.12` stdlib plus system `clang`, `otool` or `objdump`, and `nm`) that tests the two security layers sitting directly below and around compile-time functional verification.

## 2. What It Does

Verified compilers such as `Rattle` prove functional pre- and post-conditions and `IsCompiledFrom` behavioral refinement, while explicitly excluding timing channels, stack/memory side channels, and multi-turn external tool orchestration from their threat models. This companion tester audits both gaps empirically:

1. **Binary Constant-Time Lowering (`check-asm`, `check-c99`):** Disassembles compiled object files (`otool -tV` on macOS ARM64 or `objdump -d` on Linux x86_64) plus undefined symbol tables (`nm -u`) to catch variable-time integer division (`udiv`, `sdiv`, `div`, `idiv`), floating-point operations, secret-dependent conditional branches (`cbz`, `cbnz`, `tbz`, `tbnz`, `b.<cond>`, `j*`), pointer-alias overlap branches, stack-canary / large-frame spill alerts, forbidden `libm` calls, and optional ARM64 `PSTATE.DIT` (`msr dit` + `isb`) bracketing.
2. **Runtime Tool-Chain Boundaries (`run-boundaries`):** Runs four deterministic probes (`RB-01` through `RB-04`) showing where single-function compile-time proofs stop:
   - `RB-01`: Multi-turn read, stage, and external webhook exfiltration across three individually pre/post-verified tools, stopped only by session-level information-flow taint tracking.
   - `RB-02`: Real OS symlink escape and aliased parameter (`file_path`) bypass past lexical prefix checks, stopped only by `realpath` confinement and strict parameter allowlists.
   - `RB-03`: Retry storm against a verified step function using refund-on-error accounting, stopped only by monotonic non-refunding budget debit.
   - `RB-04`: 1-bit payload mutation in a stored JSON execution log, caught only by a SHA-256 hash-chained receipt verifier.

## 3. Where It Goes

Run `mek-rattle-tester` in CI right after your verified compiler or C99 build step, and alongside your out-of-process runtime containment gate. It pairs cleanly with:

- [ReflectBench](https://github.com/MEKreflect/ReflectBench) for deterministic AI agent execution benchmarking
- [mek-lean-hygiene](https://github.com/MEKreflect/mek-lean-hygiene) for Lean 4 proof-hygiene scanning and multi-kernel checks
- [mek-mcp-escape-lab](https://github.com/MEKreflect/mek-mcp-escape-lab) for multi-turn MCP agent escape vs deterministic containment testing
- Research notes on [Compile-Time and Runtime Boundaries](https://mekreflect.com/research/compile-time-and-runtime-boundaries/)

## 4. How It Runs

Run the full test suite under isolated Python bytecode-free flags:

```sh
make test
make test-opt
```

Run the live positive and negative `clang` plus boundary demo:

```sh
make demo
```

Or invoke the CLI directly:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester check-c99 fixtures/c99/ct_pass.c
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester check-c99 fixtures/c99/ct_fail_div_branch.c
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester run-boundaries --mode compare
PYTHONDONTWRITEBYTECODE=1 python3 -I -B bin/mek-rattle-tester run-all --json
```

Exit codes are deterministic across all commands: `0` when constant-time and boundary invariants pass, `2` when a constant-time violation or unguarded boundary failure is detected, and `1` on usage, I/O, or compiler errors.

Verify file integrity with:

```sh
make verify-sha
```

## 5. What It Can Become

Teams can wire `check-asm` and `check-c99` into object-level release gates across `-O1`, `-O2`, and `-O3`, extend `binary_ct.py` with target-specific microarchitecture rules, and connect the four runtime probes (`RB-01` through `RB-04`) to live proxy policy regression suites without altering compiler kernels.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
