#!/usr/bin/env bash
# SNMK MAP - Mobile Number & Geolocation setup (Linux / macOS)
# Reuses an existing virtual environment and never overwrites .env.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1/5] Checking Python..."
PYTHON="${PYTHON:-python3}"
"$PYTHON" --version
"$PYTHON" - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10+ is required.")
PY

echo "[2/5] Locating an existing virtual environment..."
VENV=""
for candidate in venv .venv; do
  if [ -x "$candidate/bin/python" ]; then VENV="$candidate"; break; fi
done
if [ -z "$VENV" ]; then
  echo "      Creating .venv"
  "$PYTHON" -m venv .venv
  VENV=".venv"
fi
PY="$VENV/bin/python"
echo "      Using $PY"

echo "[3/5] Installing requirements (no unrelated upgrades)..."
"$PY" -m pip install --upgrade pip >/dev/null
"$PY" -m pip install -r requirements.txt

echo "[4/5] Preserving environment configuration..."
if [ ! -f .env ]; then
  cp .env.example .env
  echo "      Created .env from .env.example (fill in only what you need)."
else
  echo "      Existing .env left untouched."
fi
if ! grep -qE '^CONTACT_LOOKUP_HMAC_KEY=.+' .env; then
  echo "      Optional: set CONTACT_LOOKUP_HMAC_KEY and MOBILE_DIRECTORY_ENABLED=true to use the authorized directory."
fi

echo "[5/5] Verifying module availability..."
"$PY" - <<'PY'
import phonenumbers, httpx, fastapi, pydantic
from core.map_mobile_store import map_mobile_store
from web.map_mobile_api import router
print("      Mobile Number module OK")
PY

echo
echo "Start SNMK with:"
echo "  $PY run.py"
echo "Then open http://127.0.0.1:8000/#/map (Mobile Number is the first tab)."
