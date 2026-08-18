PYTHON ?= python

.PHONY: help run test verify demo graph clean venv

help:
	@echo "make run    - audit the vulnerable fixture (the default demo)"
	@echo "make test   - run the test suite"
	@echo "make verify - prove satrap runs on the standard library alone"
	@echo "make demo   - audit all three fixtures side by side"
	@echo "make graph  - print the vulnerable corpus as a Mermaid flowchart"
	@echo "make venv   - create .venv and install the test extra"
	@echo "make clean  - remove caches and build artifacts"

verify:
	$(PYTHON) scripts/verify_isolated.py

run:
	$(PYTHON) -m satrap audit fixtures/vulnerable --fail-on none

test:
	$(PYTHON) -m pytest tests

demo:
	@echo "=== sound (reference architecture) ==="
	@$(PYTHON) -m satrap audit fixtures/sound
	@echo
	@echo "=== deepchain (topology only) ==="
	@$(PYTHON) -m satrap audit fixtures/deepchain --fail-on none
	@echo
	@echo "=== vulnerable (one defect per agent) ==="
	@$(PYTHON) -m satrap audit fixtures/vulnerable --fail-on none

graph:
	$(PYTHON) -m satrap graph fixtures/vulnerable

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -e ".[test]" || .venv/Scripts/pip install -e ".[test]"

clean:
	$(PYTHON) -c "import shutil,pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
	$(PYTHON) -c "import shutil; shutil.rmtree('.pytest_cache', ignore_errors=True)"
	$(PYTHON) -c "import shutil; shutil.rmtree('satrap.egg-info', ignore_errors=True)"
