#!/bin/sh
# Runs the huntleash PreToolUse hook. Uses an installed `huntleash` if present,
# otherwise runs straight from the plugin source (the hook has no dependencies).
if command -v huntleash >/dev/null 2>&1; then
  exec huntleash hook
fi
PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(dirname "$0")/..}"
PYTHONPATH="$PLUGIN_ROOT/src${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m huntleash.hook
