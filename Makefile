# CommitGuard developer and demo commands. Run `make help`.
# Uses a local virtualenv in .venv (Python 3.11+). `make check` runs the same gate as CI.

PY ?= python3
VENV := .venv
BIN := $(VENV)/bin
PORT ?= 8080

.DEFAULT_GOAL := help
.PHONY: help venv install lint test fuzz bench evals check lock serve load demo demo-attack demo-verify docker docker-smoke clean

help: ## Show this list
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[1m%-14s\033[0m %s\n", $$1, $$2}'

$(BIN)/python:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip

install: $(BIN)/python ## Create .venv and install with dev tools
	$(BIN)/pip install -q -e ".[dev]"

lint: ## Ruff (incl. Bandit security rules) and mypy
	$(BIN)/ruff check .
	$(BIN)/mypy

test: ## Unit, integration, regression and fuzz tests with the coverage gate
	$(BIN)/pytest -q --cov

fuzz: ## Deep property-based fuzzing (1500 examples per property)
	HYPOTHESIS_PROFILE=ci $(BIN)/pytest -q tests/test_fuzz.py

bench: ## Performance budgets for the hot paths
	$(BIN)/pytest tests/test_perf.py --benchmark-enable --benchmark-only --benchmark-columns=mean,max,ops -q

evals: ## Safety eval: replay a fully hijacked agent (must be 100%)
	$(BIN)/python evals/harness.py

check: lint test evals bench ## Everything CI runs that doesn't need Docker

lock: ## Re-generate the hash-locked dependency files after changing pyproject.toml
	uv pip compile pyproject.toml --python-version 3.12 --python-platform x86_64-unknown-linux-gnu \
	  --generate-hashes -o requirements.lock

serve: ## Run the server over HTTP with demo data (http://127.0.0.1:$(PORT)/mcp, /metrics, /healthz)
	COMMITGUARD_TRANSPORT=streamable-http COMMITGUARD_SEED_DEMO=1 COMMITGUARD_DB=demo.db \
	  COMMITGUARD_RUNLOG=- HOST=127.0.0.1 PORT=$(PORT) $(BIN)/commitguard-server

load: ## Load-test a running server (start `make serve` in another terminal first)
	$(BIN)/python scripts/loadtest.py --url http://127.0.0.1:$(PORT) --seconds 15 --workers 8

demo: demo-attack ## The main demo: attack blocked, human approval, audit and metrics

demo-attack: ## Hijacked agent vs CommitGuard, then a human approves the real change
	$(BIN)/python demos/attack_and_approve.py

demo-verify: ## Supply-chain demo: verify the PyPI release came from this repo's workflow
	demos/verify_release.sh $${VERSION:-0.2.0}

docker: ## Build the container image locally
	docker build -t commitguard:local .

docker-smoke: docker ## Build, then smoke- and load-test the container (needs Docker)
	scripts/smoke_test.sh commitguard:local

clean: ## Remove local build, test and demo files
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .hypothesis .benchmarks \
	  coverage.xml junit.xml loadtest-report.* smoke-container.log demo.db* runs
