# Remaining obligation decisions (all are user decisions)

Generated from `rust-anything obligations . --check --json`. Waivers need explicit user approval per item; attestations cover incomplete families.

## export (23)

- `export:agent/wifi/wifi.go#Collect`
- `export:agent/wifi/wifi.go#Signals`
- `export:internal/alerts/alerts.go#NewAlertManager`
- `export:internal/alerts/alerts_api.go#DeleteUserAlerts`
- `export:internal/alerts/alerts_api.go#UpsertUserAlerts`
- `export:internal/alerts/alerts_cache.go#NewAlertsCache`
- `export:internal/hub/config/config.go#GetYamlConfig`
- `export:internal/hub/config/config.go#SyncSystems`
- `export:internal/hub/hub.go#NewHub`
- `export:internal/hub/mcp/mcp.go#RegisterRoutes`
- `export:internal/hub/systems/system.go#MakeStableHashId`
- `export:internal/hub/systems/system_manager.go#NewSystemManager`
- `export:internal/hub/transport/ssh.go#NewSSHTransport`
- `export:internal/hub/transport/transport.go#UnmarshalResponse`
- `export:internal/hub/transport/websocket.go#NewWebSocketTransport`
- `export:internal/hub/update.go#Update`
- `export:internal/records/records.go#AverageContainerStats`
- `export:internal/records/records.go#AverageContainerStatsSlice`
- `export:internal/records/records.go#AverageProxmoxStats`
- `export:internal/records/records.go#AverageProxmoxStatsSlice`
- `export:internal/records/records.go#AverageSystemStats`
- `export:internal/records/records.go#AverageSystemStatsSlice`
- `export:internal/records/records.go#NewRecordManager`

## command (7)

- `command:rust/obligations-source.toml#fingerprint`
- `command:rust/obligations-source.toml#health`
- `command:rust/obligations-source.toml#help`
- `command:rust/obligations-source.toml#migrate`
- `command:rust/obligations-source.toml#serve`
- `command:rust/obligations-source.toml#superuser`
- `command:rust/obligations-source.toml#update`

## flag (23)

- `flag:rust/obligations-source.toml#--china-mirrors`
- `flag:rust/obligations-source.toml#--dev`
- `flag:rust/obligations-source.toml#--dir`
- `flag:rust/obligations-source.toml#--encryptionEnv`
- `flag:rust/obligations-source.toml#--help`
- `flag:rust/obligations-source.toml#--key`
- `flag:rust/obligations-source.toml#--listen`
- `flag:rust/obligations-source.toml#--queryTimeout`
- `flag:rust/obligations-source.toml#--token`
- `flag:rust/obligations-source.toml#--url`
- `flag:rust/obligations-source.toml#--version`
- `flag:rust/obligations-source.toml#-c`
- `flag:rust/obligations-source.toml#-h`
- `flag:rust/obligations-source.toml#-k`
- `flag:rust/obligations-source.toml#-l`
- `flag:rust/obligations-source.toml#-t`
- `flag:rust/obligations-source.toml#-u`
- `flag:rust/obligations-source.toml#-v`
- `flag:rust/obligations-source.toml#health/--url`
- `flag:rust/obligations-source.toml#serve/--http`
- `flag:rust/obligations-source.toml#serve/--https`
- `flag:rust/obligations-source.toml#serve/--origins`
- `flag:rust/obligations-source.toml#update/--china-mirrors`

## error-path (23)

- `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return e.BadRequestError("Bad data", err)`
- `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err`
- `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err~2`
- `error:internal/alerts/alerts_api.go#DeleteUserAlerts:return err~3`
- `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return e.BadRequestError("Bad data", err)`
- `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err`
- `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~2`
- `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~3`
- `error:internal/alerts/alerts_api.go#UpsertUserAlerts:return err~4`
- `error:internal/hub/config/config.go#GetYamlConfig:return err`
- `error:internal/hub/config/config.go#SyncSystems:return err`
- `error:internal/hub/config/config.go#SyncSystems:return err~2`
- `error:internal/hub/config/config.go#SyncSystems:return err~3`
- `error:internal/hub/config/config.go#SyncSystems:return err~4`
- `error:internal/hub/config/config.go#SyncSystems:return err~5`
- `error:internal/hub/config/config.go#SyncSystems:return err~6`
- `error:internal/hub/config/config.go#SyncSystems:return fmt.Errorf("failed to create new system: %v", err)`
- `error:internal/hub/config/config.go#SyncSystems:return fmt.Errorf("failed to find systems collection: %v", e`
- `error:internal/hub/config/config.go#SyncSystems:return fmt.Errorf("failed to parse config.yml: %v", err)`
- `error:internal/hub/mcp/mcp.go#RegisterRoutes:func RegisterRoutes(app core.App, se *core.ServeEvent) error`
- `error:internal/hub/systems/tags.go#NormalizeTags:func NormalizeTags(tags []string) ([]string, error) {`
- `error:internal/hub/transport/transport.go#UnmarshalResponse:return errors.New("nil destination")`
- `error:internal/hub/transport/transport.go#UnmarshalResponse:return fmt.Errorf("failed to unmarshal generic response data`

## Families to attest

- export: state=partial, obligations=91, unlisted=4 — 4 sites could not be enumerated (first at agent/lhm/beszel_lhm.cs:1); the Go scan lists exported top-level functions; methods, types, constants and variables are not listed
- command: state=unknown, obligations=7, unlisted=4 — no command detector for Go yet
- flag: state=unknown, obligations=23, unlisted=4 — no flag detector for Go yet
- route: state=unknown, obligations=0, unlisted=4 — no route detector for Go yet
- env: state=unknown, obligations=0, unlisted=4 — no environment variable detector for Go yet
- error-path: state=partial, obligations=68, unlisted=4 — 4 sites could not be scanned, so error paths may be missing (first at agent/lhm/beszel_lhm.cs:1)
