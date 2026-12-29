#!/usr/bin/env bash
# Re-record the full hub HTTP case set (78 baseline inputs + backup endpoints
# + outbound webhook effect) with rust-anything. Recorded cases are only ever
# produced by this script, never edited by hand.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
cat \
	"$ROOT/rust/record/hub-inputs.jsonl" \
	"$ROOT/rust/record/backup-inputs.jsonl" \
	"$ROOT/rust/record/outbound-inputs.jsonl" \
	"$ROOT/rust/record/cron-inputs.jsonl" > "$TMP"
cd "$ROOT"
rust-anything app record . \
	--inputs "$TMP" \
	--http \
	--no-traps \
	--effects http,smtp \
	--effect-response 'POST /hook=200 {"ok":true}' \
	--db-dump "sqlite3 -readonly rust/record/hub-data/data.db \"SELECT 'system',name,tags,host,port FROM systems ORDER BY name,host,port; SELECT 'alert',name,value,min,system,user,triggered FROM alerts ORDER BY name,system,user; SELECT 'quiet',user,system,type,start,end FROM quiet_hours ORDER BY user,system,type,start,end; SELECT 'monitor',system,target,protocol,port,interval,enabled,name FROM network_monitors ORDER BY system,target,protocol,port; SELECT 'user',email,name,role,verified FROM users ORDER BY email; SELECT 'settings',user,settings FROM user_settings ORDER BY user,settings; SELECT 'stat',id,system,type,length(stats) FROM system_stats ORDER BY id; SELECT 'container_stat',id,system,type,length(stats) FROM container_stats ORDER BY id; SELECT 'pve_stat',id,system,type,length(stats) FROM pve_stats ORDER BY id; SELECT 'monitor_stat',id,system,monitor,type,res_sum,success_count,total_count FROM network_monitor_stats ORDER BY id; SELECT 'alert_history',id,user,system,alert_id,name,value,resolved FROM alerts_history ORDER BY id;\"" \
	--normalize timestamps \
	--normalize uuids \
	--normalize key-order \
	--normalize 'jwt=eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
