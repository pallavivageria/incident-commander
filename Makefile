.PHONY: install install-gcp test lint eval playground demo tf-validate clean

install:
	uv sync --extra dev

install-gcp:
	uv sync --extra dev --extra gcp

test:
	uv run pytest

lint:
	uv run ruff check incident_commander tests eval

eval:
	uv run python eval/run_eval.py --mode offline

eval-live:
	uv run adk eval incident_commander eval/golden_dataset.evalset.json --config_file_path=eval/test_config.json --print_detailed_results

playground:
	@echo "Tip: You can also launch via Google Cloud agents-cli: uvx google-agents-cli playground"
	uv run adk web .

demo:
	uv run python -m incident_commander.runner --demo

tf-validate:
	cd infra/terraform && terraform init -backend=false && terraform validate

clean:
	rm -rf .pytest_cache .ruff_cache data/runtime
