#!/usr/bin/env bash
# TriagePII setup - creates a venv, installs deps, runs a demo scan.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" -m venv venv
# shellcheck disable=SC1091
source venv/Scripts/activate

pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

echo
echo "TriagePII ready. Demo scan of the synthetic sample corpus:"
echo
python -m triagepii scan samples/
echo
echo "Try:  python -m triagepii scan samples/ --unmask     (reveal raw values)"
echo "      python -m triagepii scan samples/ --json       (machine-readable)"
