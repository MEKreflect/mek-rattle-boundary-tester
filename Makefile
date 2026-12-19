PYTHON ?= python3
PY_RUN = PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -I -B

.PHONY: test test-opt demo verify-sha

test:
	$(PY_RUN) -m unittest discover -s tests -v

test-opt:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -O -I -B -m unittest discover -s tests -v

demo:
	@echo "[1/4] C99 constant-time PASS fixture (expect rc=0)"
	$(PY_RUN) bin/mek-rattle-tester check-c99 fixtures/c99/ct_pass.c
	@echo "[2/4] C99 variable-time div + branch FAIL fixture (expect rc=2)"
	@set +e; $(PY_RUN) bin/mek-rattle-tester check-c99 fixtures/c99/ct_fail_div_branch.c; rc=$$?; echo "exit_code=$$rc"; test $$rc -eq 2
	@echo "[3/4] Runtime boundaries NAIVE baseline (expect rc=2)"
	@set +e; $(PY_RUN) bin/mek-rattle-tester run-boundaries --mode naive; rc=$$?; echo "exit_code=$$rc"; test $$rc -eq 2
	@echo "[4/4] Full guarded boundary + CT check (expect rc=0)"
	$(PY_RUN) bin/mek-rattle-tester run-all

verify-sha:
	@if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi
