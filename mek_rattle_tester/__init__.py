"""Standalone companion tester for compile-time vs binary CT & runtime boundaries."""

from __future__ import annotations

from mek_rattle_tester.binary_ct import (
    DisasmAuditResult,
    Finding,
    audit_disassembly,
    audit_object_file,
    compile_and_audit_c99,
)
from mek_rattle_tester.runtime_boundaries import (
    BoundaryProbeOutcome,
    run_all_probes,
    run_probe,
)

__version__ = "1.0.2"

__all__ = [
    "__version__",
    "BoundaryProbeOutcome",
    "DisasmAuditResult",
    "Finding",
    "audit_disassembly",
    "audit_object_file",
    "compile_and_audit_c99",
    "run_all_probes",
    "run_probe",
]
