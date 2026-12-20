#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -x venv/bin/python ]]; then
    python3 -m venv venv
fi
venv/bin/python -m pip install -r requirements.txt
venv/bin/python -m pip check
venv/bin/python -c 'import web.map_workspace, phonenumbers, email_validator'
echo 'MAP dependencies ready. Start with bash run.sh from the checkout.'
