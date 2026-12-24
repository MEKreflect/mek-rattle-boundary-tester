"""Unit and live integration tests for mek-rattle-boundary-tester."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from mek_rattle_tester.binary_ct import audit_disassembly, compile_and_audit_c99  # noqa: E402
from mek_rattle_tester.runtime_boundaries import PROBE_IDS, run_all_probes, run_probe  # noqa: E402


DISASM_FIXTURE_X86_OBJDUMP_PASS = """
ct_mod.o:     file format elf64-x86-64

Disassembly of section .text:

0000000000000000 <ct_select_x86>:
   0:   48 89 f0                mov    %rsi,%rax
   3:   48 85 ff                test   %rdi,%rdi
   6:   48 0f 44 c2             cmove  %rdx,%rax
   a:   c3                      ret
"""

DISASM_FIXTURE_X86_OBJDUMP_FAIL = """
leak_mod.o:     file format elf64-x86-64

Disassembly of section .text:

0000000000000000 <secret_div_branch>:
   0:   48 89 f8                mov    %rdi,%rax
   3:   31 d2                   xor    %edx,%edx
   5:   48 f7 f6                div    %rsi
   8:   48 99                   cqo
   a:   48 f7 f9                idiv   %rcx
   d:   40 f6 c7 01             test   $0x1,%dil
  11:   75 05                   jne    18 <secret_div_branch+0x18>
  13:   f2 0f 59 c1             mulsd  %xmm1,%xmm0
  17:   c3                      ret
  18:   e8 00 00 00 00          call   1d <secret_div_branch+0x1d>
"""

DISASM_FIXTURE_ARM64_DIT_PASS = """
(__TEXT,__text) section
_ct_dit_kernel:
0000000000000000\tmrs\tx8, dit
0000000000000004\tmsr\tdit, #0x1
0000000000000008\tisb
000000000000000c\teor\tx0, x0, x1
0000000000000010\tisb
0000000000000014\tmsr\tdit, x8
0000000000000018\tret
"""

DISASM_FIXTURE_ARM64_ALIAS_AND_FP_FAIL = """
(__TEXT,__text) section
_bad_vec:
0000000000000000\tsub\tx8, x1, x0
0000000000000004\tcmp\tx8, #0x20
0000000000000008\tb.lo\t0x18
000000000000000c\tscvtf\td0, x0
0000000000000010\tfadd\td0, d0, d1
0000000000000014\tcbz\tx2, 0x18
0000000000000018\tret
"""


class BinaryConstantTimeTests(unittest.TestCase):
    def test_live_clang_ct_pass_fixture(self) -> None:
        c_file = REPO_ROOT / "fixtures" / "c99" / "ct_pass.c"
        for opt in ("-O1", "-O2", "-O3"):
            res, meta = compile_and_audit_c99(c_file, opt_level=opt)
            self.assertTrue(res.passed, f"{opt} failed unexpectedly: {res.findings}")
            self.assertEqual(res.counts["div"], 0)
            self.assertEqual(res.counts["fp"], 0)
            self.assertEqual(res.counts["branch"], 0)
            self.assertGreater(res.instruction_count, 10)
            self.assertTrue(meta["temp_dir_cleaned"])

    def test_live_clang_ct_fail_fixture(self) -> None:
        c_file = REPO_ROOT / "fixtures" / "c99" / "ct_fail_div_branch.c"
        res, _ = compile_and_audit_c99(c_file, opt_level="-O2")
        self.assertFalse(res.passed)
        self.assertGreaterEqual(res.counts["div"], 2)  # udiv + sdiv
        self.assertGreaterEqual(res.counts["branch"], 1)  # tbnz / b.cond

    def test_live_clang_x86_64_cross_target_if_supported(self) -> None:
        if sys.platform != "darwin":
            return
        pass_res, _ = compile_and_audit_c99(
            REPO_ROOT / "fixtures" / "c99" / "ct_pass.c",
            opt_level="-O2",
            target="x86_64-apple-darwin",
        )
        self.assertTrue(pass_res.passed, pass_res.findings)
        self.assertEqual(pass_res.arch, "x86_64")

        fail_res, _ = compile_and_audit_c99(
            REPO_ROOT / "fixtures" / "c99" / "ct_fail_div_branch.c",
            opt_level="-O2",
            target="x86_64-apple-darwin",
        )
        self.assertFalse(fail_res.passed)
        self.assertEqual(fail_res.arch, "x86_64")
        self.assertGreaterEqual(fail_res.counts["div"], 2)
        self.assertGreaterEqual(fail_res.counts["branch"], 1)

    def test_disasm_fixture_x86_objdump_pass_and_fail(self) -> None:
        pass_res = audit_disassembly(DISASM_FIXTURE_X86_OBJDUMP_PASS)
        self.assertEqual(pass_res.arch, "x86_64")
        self.assertEqual(pass_res.disasm_format, "objdump")
        self.assertTrue(pass_res.passed, pass_res.findings)

        fail_res = audit_disassembly(
            DISASM_FIXTURE_X86_OBJDUMP_FAIL,
            external_symbols=["sqrt", "__stack_chk_fail"],
        )
        self.assertEqual(fail_res.arch, "x86_64")
        self.assertFalse(fail_res.passed)
        self.assertEqual(fail_res.counts["div"], 2)
        self.assertEqual(fail_res.counts["branch"], 1)
        self.assertEqual(fail_res.counts["fp"], 1)
        self.assertEqual(fail_res.counts["libm_symbol"], 1)
        self.assertEqual(fail_res.counts["stack_spill_alert"], 1)

    def test_arm64_dit_requirement_and_alias_fp_detection(self) -> None:
        dit_ok = audit_disassembly(DISASM_FIXTURE_ARM64_DIT_PASS, require_dit=True)
        self.assertTrue(dit_ok.passed, dit_ok.findings)
        self.assertEqual(dit_ok.dit_msr_count, 2)

        dit_missing = audit_disassembly(
            "(__TEXT,__text) section\n_leaf:\n00000000\teor\tx0, x0, x1\n00000004\tret\n",
            arch="arm64",
            require_dit=True,
        )
        self.assertFalse(dit_missing.passed)
        self.assertEqual(dit_missing.counts["dit_missing"], 1)

        bad_vec = audit_disassembly(DISASM_FIXTURE_ARM64_ALIAS_AND_FP_FAIL, external_symbols=["_expf"])
        self.assertFalse(bad_vec.passed)
        self.assertEqual(bad_vec.counts["alias_check"], 1)
        self.assertEqual(bad_vec.counts["fp"], 2)
        self.assertEqual(bad_vec.counts["branch"], 1)
        self.assertEqual(bad_vec.counts["libm_symbol"], 1)


class RuntimeBoundaryTests(unittest.TestCase):
    def test_all_four_probes_compare_naive_vs_guarded(self) -> None:
        summary = run_all_probes(probe_filter="all", mode="compare")
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["passed_count"], 4)
        self.assertTrue(summary["all_passed"])
        for pid, item in zip(PROBE_IDS, summary["probes"]):
            self.assertEqual(item["probe_id"], pid)
            self.assertFalse(item["naive"]["boundary_held"], f"{pid} naive unexpectedly held")
            self.assertTrue(item["guarded"]["boundary_held"], f"{pid} guarded failed")

    def test_naive_and_guarded_modes_individually(self) -> None:
        for pid in PROBE_IDS:
            naive_res = run_probe(pid, mode="naive")
            self.assertFalse(naive_res["passed"])
            guarded_res = run_probe(pid, mode="guarded")
            self.assertTrue(guarded_res["passed"])


class CliIntegrationTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-I", "-B", str(REPO_ROOT / "bin" / "mek-rattle-tester"), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_cli_exit_codes_and_json_contract(self) -> None:
        r_pass = self._run_cli("check-c99", str(REPO_ROOT / "fixtures" / "c99" / "ct_pass.c"), "--json")
        self.assertEqual(r_pass.returncode, 0, r_pass.stderr)
        pass_data = json.loads(r_pass.stdout)
        self.assertTrue(pass_data["audit"]["passed"])

        r_fail = self._run_cli("check-c99", str(REPO_ROOT / "fixtures" / "c99" / "ct_fail_div_branch.c"), "--json")
        self.assertEqual(r_fail.returncode, 2, r_fail.stderr)
        fail_data = json.loads(r_fail.stdout)
        self.assertFalse(fail_data["audit"]["passed"])
        self.assertGreaterEqual(fail_data["audit"]["counts"]["div"], 2)

        r_naive = self._run_cli("run-boundaries", "--mode", "naive", "--json")
        self.assertEqual(r_naive.returncode, 2, r_naive.stderr)
        naive_data = json.loads(r_naive.stdout)
        self.assertFalse(naive_data["all_passed"])

        r_all = self._run_cli("run-all", "--json")
        self.assertEqual(r_all.returncode, 0, r_all.stderr)
        all_data = json.loads(r_all.stdout)
        self.assertTrue(all_data["all_passed"])
        self.assertTrue(all_data["ct_fail_negative_control"]["caught"])

        if os.uname().machine.lower() in {"arm64", "aarch64"}:
            r_dit = self._run_cli("run-all", "--require-dit", "--json")
            self.assertEqual(r_dit.returncode, 0, r_dit.stdout + r_dit.stderr)
            dit_data = json.loads(r_dit.stdout)
            self.assertTrue(dit_data["all_passed"])
            self.assertGreaterEqual(dit_data["ct_pass"]["audit"]["dit_msr_count"], 2)

        r_err = self._run_cli("check-c99", str(REPO_ROOT / "fixtures" / "c99" / "missing_file.c"))
        self.assertEqual(r_err.returncode, 1)

    def test_no_stray_temp_artifacts(self) -> None:
        tmp_base = Path(tempfile.gettempdir())
        before = {p.name for p in tmp_base.glob("mek_rattle_*")}
        self._run_cli("run-all")
        after = {p.name for p in tmp_base.glob("mek_rattle_*")}
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
