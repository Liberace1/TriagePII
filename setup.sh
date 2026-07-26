#!/usr/bin/env bash
# TriagePII setup - creates a venv, installs deps, launches the web UI.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" -m venv venv
# shellcheck disable=SC1091
source venv/Scripts/activate

pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

echo
echo "TriagePII ready. Launching the local web UI at http://127.0.0.1:8770 ..."
echo "(Ctrl+C to stop. CLI instead:  python -m triagepii scan samples/)"
echo
python -m triagepii.web
