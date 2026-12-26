.PHONY: install test lint bench serve lab docker clean

install:            ## create the venv and install HEX + dev tools
	python3 -m venv .venv
	.venv/bin/pip install -e ".[dev]"

test:               ## 121 tests, no Docker and no network needed
	.venv/bin/pytest

lint:
	.venv/bin/ruff check hex tests

bench:              ## the six measured properties -> reports/benchmark.md
	.venv/bin/hex bench --repeats 2 --db .hex/hex.db --out reports/benchmark.md

serve:              ## dashboard on http://127.0.0.1:8000 (in-process lab)
	.venv/bin/hex serve --port 8000 --db .hex/hex.db

lab:                ## the vulnerable services, standalone
	.venv/bin/hex lab

docker:             ## dashboard in compose (lab services available separately)
	docker compose -f docker/docker-compose.yml up --build hex

clean:
	rm -rf .hex reports/benchmark.md reports/benchmark.json .pytest_cache .ruff_cache
