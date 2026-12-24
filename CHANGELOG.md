# Changelog

All notable changes to `mek-rattle-boundary-tester` are documented in this file.

## v1.0.2 (2026-12-24)

- Added `fixtures/c99/ct_pass_arm64_dit.c` with balanced ARM64 `PSTATE.DIT` bracketing and wired `run-all --require-dit` to audit it with CLI integration test coverage.
- Disabled Python bytecode emission (`sys.dont_write_bytecode = True`) in `bin/mek-rattle-tester`.
- Expanded `.github/workflows/ci.yml` verification matrix to Python 3.10 and Python 3.12 on `ubuntu-latest` and `macos-latest`, aligned release note publication with `CHANGELOG.md`, and bumped package version to `1.0.2`.

## v1.0.1 (2026-12-20)

- Added immutable release tag enforcement (`guard-release-tag-immutability`) and signed release artifact publication (`release-tag-and-attest`) in `.github/workflows/ci.yml` producing deterministic source archives, SHA-256 digests, keyless Sigstore Cosign signature bundles, and GitHub SLSA Build Level 2 provenance attestations.
- Aligned package version metadata (`mek_rattle_tester/__init__.py` and `CITATION.cff`) to `1.0.1`.
- Standardized `LICENSE` to verbatim Apache License 2.0 text and moved copyright and attribution notices to `NOTICE`.
- Added `.github/dependabot.yml` for automated weekly GitHub Actions update checks.

## v1.0.0 (2026-12-19)

- Initial release of the post-assembler constant-time disassembly gate (`check-asm`, `check-c99`) and runtime boundary probe suite (`RB-01` through `RB-04`).
