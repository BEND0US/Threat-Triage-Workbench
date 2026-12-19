#!/bin/sh
# All local checks. Run from anywhere inside an environment with '.[dev]' installed.
set -eu
cd "$(dirname "$0")/.."
ruff check .
ruff format --check .
mypy
pytest -q --cov=app
