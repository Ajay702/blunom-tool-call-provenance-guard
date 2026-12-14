#!/bin/sh
# Unit tests, full re-evaluation with a regression gate, and the web build.
set -e
cd "$(dirname "$0")"
(cd engine && python3 -m unittest discover -s tests -t .)
(cd engine && python3 -m provguard.evaluate --check)
(cd web && { [ -d node_modules ] || npm install --silent; } && npm run build --silent)
echo "check.sh: all passed"
