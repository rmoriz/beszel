#!/usr/bin/env bash
# Run a hub binary with the fixed-port SMTP forwarder used by recorded SMTP
# effect cases (the recorder exports SMTP_PORT for its ephemeral sink).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${SMTP_PORT:-}" ]]; then
	python3 "$SCRIPT_DIR/smtp_forward.py" 2525 "$SMTP_PORT" $$ &
	for _ in $(seq 1 50); do
		if (echo >/dev/tcp/127.0.0.1/2525) 2>/dev/null; then break; fi
		sleep 0.05
	done
fi
exec "$@"
