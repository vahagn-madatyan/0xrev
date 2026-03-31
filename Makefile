.PHONY: install lint typecheck test format clean all

all: lint typecheck test

install:
	uv sync --all-extras

lint:
	uv run ruff check src/ tests/

typecheck:
	uv run pyright src/

test:
	uv run pytest tests/ -v --tb=short

format:
	uv run ruff format src/ tests/
	uv run ruff check --fix src/ tests/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	rm -rf .ruff_cache dist build *.egg-info
