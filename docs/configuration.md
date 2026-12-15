# Configuration

## Files

Default directories follow the operating system and privilege level:

| Platform and account | Configuration | Data | Cache | Logs | Backups |
| --- | --- | --- | --- | --- | --- |
| Linux system service | `/etc/webappsgo/usenexus` | `/var/lib/webappsgo/usenexus` | `/var/cache/webappsgo/usenexus` | `/var/log/webappsgo/usenexus` | `/mnt/Backups/webappsgo/usenexus` |
| Linux user | `~/.config/webappsgo/usenexus` | `~/.local/share/webappsgo/usenexus` | `~/.cache/webappsgo/usenexus` | `~/.local/log/webappsgo/usenexus` | `~/.local/share/Backups/webappsgo/usenexus` |
| macOS system service | `/Library/Application Support/webappsgo/usenexus` | `/Library/Application Support/webappsgo/usenexus/data` | `/Library/Caches/webappsgo/usenexus` | `/Library/Logs/webappsgo/usenexus` | `/Library/Backups/webappsgo/usenexus` |
| macOS user | `~/Library/Application Support/webappsgo/usenexus` | same as configuration | `~/Library/Caches/webappsgo/usenexus` | `~/Library/Logs/webappsgo/usenexus` | `~/Library/Backups/webappsgo/usenexus` |
| FreeBSD, OpenBSD, or NetBSD system service | `/usr/local/etc/webappsgo/usenexus` | `/var/db/webappsgo/usenexus` | `/var/cache/webappsgo/usenexus` | `/var/log/webappsgo/usenexus` | `/var/backups/webappsgo/usenexus` |
| FreeBSD, OpenBSD, or NetBSD user | `~/.config/webappsgo/usenexus` | `~/.local/share/webappsgo/usenexus` | `~/.cache/webappsgo/usenexus` | `~/.local/log/webappsgo/usenexus` | `~/.local/share/Backups/webappsgo/usenexus` |
| Windows service | `%ProgramData%\webappsgo\usenexus` | `%ProgramData%\webappsgo\usenexus\data` | `%ProgramData%\webappsgo\usenexus\cache` | `%ProgramData%\webappsgo\usenexus\logs` | `%ProgramData%\Backups\webappsgo\usenexus` |
| Windows user | `%AppData%\webappsgo\usenexus` | `%LocalAppData%\webappsgo\usenexus` | `%LocalAppData%\webappsgo\usenexus\cache` | `%LocalAppData%\webappsgo\usenexus\logs` | `%LocalAppData%\Backups\webappsgo\usenexus` |
| Container | `/config/usenexus` | `/data/usenexus` | `/data/usenexus/cache` | `/data/log/usenexus` | `/data/backups/usenexus` |

SQLite files use `{data_dir}/db/` natively. The container image sets
`DATABASE_DIR=/data/db/sqlite`. The container's article spool is
`/data/usenexus/spool`. `--config`, `--data`, `--db-dir`, `--spool-dir`,
`--cache`, `--log`, and `--backup` override their corresponding directories;
the matching directory environment variables apply at every start.

| File | Purpose |
| --- | --- |
| `server.yml` | Base settings; created on first run. |
| `server.d/*.yml` and `server.d/*.yaml` | Optional drop-ins, merged in byte-wise filename order. Hidden files, backups, unsupported extensions, and subdirectories are ignored. Symlinked drop-ins are read through their targets and are not modified. |
| `secrets.yml` | The single credentials file. |

## Precedence

Settings are merged by key from lowest to highest priority:

1. Built-in defaults.
2. `server.yml`.
3. Drop-ins in `server.d/`, in byte-wise filename order.
4. Generated `server.d/cluster.yml` in Cluster Mode.
5. `secrets.yml` for credential keys.
6. Every-start environment variables.
7. Command-line flags.

Maps merge recursively. A scalar or list at a higher layer replaces the lower
value. For example, `server.branding.title` may be `usenexus` by default,
`Local title` in `server.yml`, `Drop-in title` in `server.d/20-branding.yml`,
and `Cluster title` in the generated cluster file. In Cluster Mode the
database value in `server.d/cluster.yml` wins on every node.

## Missing, empty and invalid values

A missing or `null` value leaves the lower layer in effect. An empty string,
list, or map also falls through unless that key's reference entry defines an
empty value as meaningful. Examples include `web.cors: ""` (disable CORS),
an empty keyserver list (publish nowhere), and an empty SMTP host (use relay
detection). See the reference entries for each key's empty-value behavior.

An invalid value is ignored with one warning naming its file, line, and key;
the next lower layer applies. A YAML file that cannot be parsed is skipped at
startup, or its last valid copy remains active during reload. Invalid values
do not stop startup except for a malformed `server.token` or unusable
`server.yml`/`secrets.yml` permissions.

For example, if `server.yml` sets `server.port: 8123` and a drop-in sets
`server.port: 0`, the invalid drop-in value is ignored and port `8123` remains
active. A nonempty `PORT` environment variable or `--port` flag takes
precedence and shadows file values.

## Console output

`output.color` and `output.emoji` accept booleans. Color and emoji decoration
are available only on a capable stdout TTY. A non-empty `NO_COLOR` disables
both; `TERM=dumb` disables both, while an explicit `--color=on` can restore
ANSI color only. `output.emoji: false` selects the plain startup banner.
`USENEXUS_OUTPUT_COLOR` and `USENEXUS_OUTPUT_EMOJI` override these settings for
each process start and are not saved.

## Where changes are saved

The admin panel, CLI, setup flow, and API write a setting to the file that
currently supplies it. When only a built-in default supplies the value, the
setting is written to `server.yml`; credentials go to `secrets.yml`; shared
Cluster Mode settings go to the cluster database. Writes preserve other
settings and comments in the supplying file. A read-only source causes the
change to fail with that file named. Environment- and flag-supplied values are
read-only and show their source.

## Environment variables

Every-start variables are read on each process start and are never saved:

| Variable | Effect |
| --- | --- |
| `PORT` | HTTP listener port, including the dual-port form. |
| `LISTEN` | HTTP listener address. |
| `NNTP_PORT`, `NNTPS_PORT`, `SMTP_IN_PORT` | Project-specific every-start overrides for the NNTP, NNTPS, and inbound SMTP listener ports, as defined in `SPEC.md`. |
| `DOMAIN` | Comma-separated hostnames. Entries normalize scheme, path, query, fragment, port, case, and trailing dot before validation; duplicates collapse. Invalid values and overlay addresses are skipped with one startup warning. |
| `MODE`, `DEBUG` | Run mode and debug flag. |
| `PID_FILE` | PID file path. |
| `TZ` | Time zone used for formatting. |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, `CACHE_DIR` | App directory locations. |
| `NO_COLOR`, `TERM` | Terminal color and capability behavior. |
| `USENEXUS_OUTPUT_COLOR`, `USENEXUS_OUTPUT_EMOJI` | Per-process console output policy; these are not saved. |

Init-only variables seed configuration on the first run. Later changes to
these environment variables do not override saved values:

| Variable | Initial setting |
| --- | --- |
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title`, `server.branding.tagline`. |
| `DATABASE_URL` or `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | `server.database`; credentials go to `secrets.yml`. `DATABASE_URL` takes precedence over separate `DB_*` values. |
| `CACHE_URL` or `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | `server.cache`; credentials go to `secrets.yml`. |
| `CLUSTER_API_KEY`, `CLUSTER_API_SERVER` | Automated cluster initialization/join until the node joins. These are not recommended for manual use. |
| `I2P_ENABLED` | `server.i2p.enabled`; `--i2p` remains an every-start flag. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Outbound SMTP settings; `SMTP_PASSWORD` goes to `secrets.yml`. An empty `SMTP_HOST` keeps relay detection enabled. |

`${NAME}` and `${NAME:-default}` references inside configuration values are
resolved on every load. No other environment variables are read as settings.

## Cluster Mode

`server.port`, `server.address`, `server.fqdn`, `server.mode`,
`server.api_version`, `server.baseurl`, `server.pidfile`, `server.daemonize`,
`server.debug.*`, `server.database`, `server.cache`, `server.ssl`, and
`server.trusted_proxies` are node-local. Other settings are shared. Shared
settings come from the cluster database and are written to the generated
`server.d/cluster.yml`; local edits to those keys in `server.yml` or a
hand-written drop-in have no effect. Secrets are synchronized separately in
encrypted form.

## Upgrading

If `server.yaml` exists and `server.yml` does not, startup renames it to
`server.yml`. If both exist, `server.yml` is used. The legacy `yaml.d/`
directory is renamed to `server.d/` when the new directory is absent; when
both exist, `server.d/` is used. Legacy configuration keys are renamed in
place with a byte-for-byte `.bak` copy beside the changed file. The legacy
`server.https_port` key is folded into `server.port` as a quoted dual-port
value when `server.port` contains one valid port; otherwise the legacy key is
removed. See the upgrade notes in the relevant key reference entries before
removing backups.

## Reference

The server starts with `server.yml`, then recursively merges regular `.yml` and
`.yaml` files in `server.d/` in filename order. A later scalar or list replaces
the earlier value; maps merge by key. Hidden files, backups, unsupported
extensions, and subdirectories are ignored. Symlinked drop-ins are read through
their targets and are never modified by the server. Operators may split
settings into drop-ins; for example, a maintenance drop-in can contain:

```yaml
server:
  scheduler:
    timezone: America/New_York
```

An absent `server.yml` uses built-in defaults and still loads available drop-ins.
Settings changed through the server are written to the file that currently
supplies each value. When only a built-in default applies, the server writes to
`server.yml`. The server never creates files in `server.d/` except the generated
`cluster.yml` in Cluster Mode.

### HTTP server settings

```yaml
server:
  baseurl: /
  compression:
    enabled: true
    level: 5
    types:
      - text/html
      - text/css
      - text/javascript
      - application/json
      - application/xml
  limits:
    max_body_size: 10MB
    read_timeout: 30s
    write_timeout: 30s
    idle_timeout: 120s
    # Optional; omit to use the CPU-scaled limit.
    max_active_requests: 128
```

`server.baseurl` is `/` or a path prefix such as `/usenexus`. Trusted proxy
prefix headers take precedence per request. The prefix applies to routes,
static assets, redirects and links. Both prefixed paths with and without a
trailing slash work.

`server.compression` enables response compression for the listed MIME types;
the compression level is 1 through 9. `server.limits.max_body_size` accepts a
positive byte size with a unit. `max_active_requests` accepts 1 through 65,536;
when omitted, it is `max(32, min(4096, logical CPUs × 64))`. Requests over the
active limit receive `503 Service Unavailable` with `Retry-After: 1`; bodies
over the configured size receive `413 Request Entity Too Large`. Read, write
and idle timeouts require positive durations with units. Changes to these
settings apply through the HTTP configuration reload.

Explicit `null` values reset their setting to its default and log the file,
line, and setting path. A duplicate key resets only that setting, keeps valid
siblings, and logs the file, line, and setting path. If a YAML file cannot be
parsed, usenexus keeps that file's last valid copy for the current process, or
uses built-in defaults when no valid copy exists, then re-merges the current
drop-ins and secrets. Unknown keys are
ignored with one warning that identifies the file, line, and dotted key path.
Configuration parse errors do not prevent startup. An unreadable configuration
directory remains a startup error.

When upgrading from an older installation, `yaml.d/` is renamed to `server.d/`
once if `server.d/` does not exist. If both directories exist, `server.d/` is
used and `yaml.d/` is ignored with one warning. If the configuration directory
is read-only, the old directory remains in place and is read as the drop-in
directory; the server does not move or split settings between configuration
files.

CLI release downloads use the top-level `cli` section in `server.yml` or an
existing drop-in. The default
directory is `{data_dir}/cli`; releases are operator-provisioned with a
`version.txt`, a `sha256.txt` manifest, and platform binaries. Downloads are
public by default; enable `require_auth` to require a valid bearer token.

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

Boolean settings accept case-insensitive forms such as `true`/`false`,
`yes`/`no`, `1`/`0`, `on`/`off`, and `enable`/`disable`. An invalid value in
configuration or an environment variable logs a warning and keeps the
configured default; an invalid boolean in a request returns a validation error.

Webhook destinations must use HTTPS and resolve to public addresses by default.
Self-hosted installations that intentionally target private networks can set
`server.webhooks.allow_private_targets: true`; unspecified and multicast targets
remain blocked.

```yaml
server:
  restore:
    max_archive_size: 20GB
    max_expanded_size: 50GB
    max_files: 1000000
    max_path_length: 4096
```

These are example values; built-in defaults apply when a value is omitted:

```yaml
server:
  address: "[::]"
  port: 80
  trusted_proxies:
    additional: []
    client_ip_header: auto
  security:
    allowlist: []
  healthz:
    root:
      enabled: false
  geoip:
    enabled: true
    deny_countries: []
    allow_countries: []
    presets: {}
  admin_path: administration
  api_version: v1
  mode: production
  users:
    enabled: true
    registration:
      mode: open
      require_email_verification: true
      allowed_domains: []
      blocked_domains: []
      invite_expiration_days: 7
    roles:
      available: [admin, moderator, user]
      default: user
      permissions: {}
  database:
    driver: sqlite
  session:
    admin: {cookie_name: admin_session, max_age: 30d, idle_timeout: 24h}
    user: {cookie_name: user_session, max_age: 7d, idle_timeout: 24h}
    extend_on_activity: true
    secure: auto
    http_only: true
    same_site: strict
  rate_limit:
    read: {requests: 120, window: 60}
    write: {requests: 10, window: 60}
    health: {requests: 120, window: 60}
    strict: {requests: 10, window: 900}
    auth_failures: {requests: 5, window: 900}
    global_burst: 240
    auth:
      login: {requests: 5, window: 900}
      password_reset: {requests: 3, window: 3600}
      registration: {requests: 5, window: 3600}
      file_upload: {requests: 10, window: 3600}
  seo:
    feed:
      max_items: 50
      title: ""
  features:
    custom_domains:
      max_domains_per_user: 5
      max_domains_per_org: 20
      require_ssl: true
      allow_apex: true
      allow_subdomain: true
      allow_wildcard: false
      verification_ttl: 24h
      ssl_renewal_days: 7
      reserved: [localhost, "*.local", "*.test", "*.example", "*.invalid"]
      blocked_patterns: [".*\\.(gov|mil|edu)$"]
  ssl:
    enabled: false
    cert: ""
    key: ""
    min_version: TLS1.2
    letsencrypt:
      enabled: false
      email: ""
      challenge: http-01
      staging: false
      domains: []
      dns_provider: ""
  branding:
    content:
      privacy: ""
      terms: ""
  webhooks:
    allow_private_targets: false
  scheduler:
    timezone: America/New_York
    catch_up_window: 1h
    tasks:
      ssl_renewal: {schedule: "0 3 * * *", enabled: true}
      geoip_update: {schedule: "0 3 * * 0", enabled: true}
      blocklist_update: {schedule: "0 4 * * *", enabled: true, retry_on_fail: true, retry_delay: 1h}
      ip_block_cleanup: {schedule: "@every 1m", enabled: true}
      security_cleanup: {schedule: "0 3 * * *", enabled: true}
      keyserver_retry: {schedule: "@every 15m", enabled: true}
      peer_feed_retry: {schedule: "@every 1m", enabled: true, retry_on_fail: true, retry_delay: 1m}
      webhook_delivery: {schedule: "@every 1m", enabled: true, retry_on_fail: true, retry_delay: 1m}
      digest_delivery: {schedule: "@every 15m", enabled: true, retry_on_fail: true, retry_delay: 15m}
      cve_update: {schedule: "0 5 * * *", enabled: true, retry_on_fail: true, retry_delay: 5m}
      update_check: {schedule: "0 6 * * *", enabled: true}
      public_ip_refresh: {schedule: "@every 12h", enabled: true}
      session_cleanup: {schedule: "@every 15m", enabled: true}
      token_cleanup: {schedule: "@every 15m", enabled: true}
      log_rotation: {schedule: "0 0 * * *", enabled: true}
      backup_daily: {schedule: "0 2 * * *", enabled: true}
      backup_hourly: {schedule: "@hourly", enabled: false}
      healthcheck_self: {schedule: "@every 5m", enabled: true}
      tor_health: {schedule: "@every 10m", enabled: true}
      i2p_health: {schedule: "@every 10m", enabled: true}
      cluster_heartbeat: {schedule: "@every 30s", enabled: true}
      custom_domain_verification: {schedule: "*/15 * * * *", enabled: true}
      custom_domain_ssl_renewal: {schedule: "0 4 * * *", enabled: true}
      custom_domain_cleanup: {schedule: "0 5 * * *", enabled: true}
  metrics:
    enabled: true
    root:
      enabled: true
    auth:
      allow_unauthenticated: false
      tokens:
        prometheus: ""
        grafana: ""
        loki: ""
    include_system: true
    include_runtime: true
    loki:
      max_entries: 1000
      max_age: 1h
    duration_buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]
    size_buckets: [100, 1000, 10000, 100000, 1000000, 10000000]
nntp:
  address: 0.0.0.0
  port: 119
  tls_port: 563
  mode: both
  peer_max_age: 720h
  peer_articles_per_minute: 60
  peer_bytes_per_minute: 10485760
  max_connections: 256
  max_connections_per_ip: 10
  auth_required_for_post: true
  auth_required_for_read: false
smtp_in:
  address: 0.0.0.0
  port: 25
  require_starttls: false
  auth_enabled: false
  require_auth: false
  max_message_size: 10485760
  max_recipients: 50
  max_connections: 256
auth:
  password_reset_ttl: 1h
  partial_session_ttl: 5m
```

Privacy and consent settings use the merged configuration. The application
validates the complete `server.privacy` schema on load and save. Operators may
keep these settings in `server.yml` or an existing drop-in; changes are saved
to the file supplying the setting.

```yaml
server:
  privacy:
    data:
      sold: false
    cookies:
      essential:
        enabled: true
      preferences:
        enabled: true
      analytics:
        enabled: true
        description_suffix_not_sold: Analytics data is anonymized and never sold.
        description_suffix_sold: Analytics data may be shared with third parties.
```

The server-wide notification policy holds WebUI toast settings, event defaults,
retention period, database-failure and disk-space thresholds, and SSL alert
preferences. These settings use the merged configuration and are saved to the
file supplying each setting. SMTP credentials remain in `secrets.yml`; the
administrator policy page and API never return or overwrite them.

```yaml
server:
  notifications:
    webui:
      position: top-right
      duration: 3
      warning_duration: 5
    retention_days: 30
    database_error:
      enabled: true
      failures: 3
      repeat: 24h
    disk_low:
      enabled: true
      threshold_percent: 85
      repeat: 24h
```

Optional analytics provider settings use `server.tracking` in the merged
configuration.
Supported types are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`,
`umami`, `simple`, and `cloudflare`. Tracking is disabled when `type` is empty
or `none`. The browser renders provider scripts only after analytics consent,
and never for Tor or I2P requests. Administrators can manage these settings at
`/server/{admin_path}/tracking`.

```yaml
server:
  tracking:
    type: plausible
    id: example.com
    url: ""
```

Site-wide notices use `web.announcements` in the merged configuration.
Announcements are enabled by default, with no messages until an administrator
adds one. Each message has a unique lowercase `id`, a `type` (`info`,
`warning`, `error`, or `success`), a title, a plain-text message, optional
RFC 3339 UTC `start` and `end` timestamps, and a `dismissible` flag. Blank
start and end values mean immediately and no expiry, respectively. Notices are
shown only while enabled and inside their time window. Administrators manage
them at `/server/{admin_path}/announcements`; visitor dismissal is stored in
the `dismissed_announcements` cookie.

Cookie consent is stored in the essential `cookie_consent` cookie. Accept,
decline, and preference management use server-rendered forms and work without
JavaScript. Optional preference and analytics cookies remain disabled until
the visitor consents.

The daily `update_check` saves the last successful channel result for the
server's `--status` command. Status reports `available` or `current` only when
the result is at most 48 hours old and matches the running version; older or
missing results show `unknown`. A failed check leaves the previous successful
result unchanged.

The built-in scheduler persists task state and run history, catches up missed
runs within the configured window, isolates task panics, and applies per-task
timeouts. Its task list is available in the server administrator page. The
`security_cleanup` task retains released and expired IP-block history for the
configured period. The `digest_delivery` task checks for subscriber digest
batches every 15 minutes and retries temporary SMTP failures. Groups can use daily or weekly
delivery windows, or a threshold trigger based on article count, total message
size, or either configured threshold. The default remains daily delivery.

The implemented configuration fields are:

| Field | Type | Default | Restart needed? | Notes |
|---|---|---|---|---|
| `server.address` | string | `[::]` | Yes | HTTP bind address; the every-start `LISTEN` variable or `--address` flag overrides it. |
| `server.port` | integer or comma-separated port pair | `80` (application container) or a random 64xxx port | Yes | One port selects HTTP (port `443` selects HTTPS-only unless `server.ssl.enabled` overrides it); two ports enable HTTP and HTTPS with HTTP redirect. `PORT` or `--port` overrides it. |
| `server.cluster.id` / `.display_name` / `.public_url` | string | empty | No | Node identity and advertised URL; configure an ID and display name for joined cluster nodes. |
| `server.daemonize` / `.pidfile` | boolean | false / true | Yes | Daemon and PID-file behavior for supported service launches. |
| `server.i18n.default_language` / `.available_languages` | string / array[string] | `en` / built-in languages | No | Default UI language and languages offered by the application. |
| `server.trusted_proxies.additional` | array[string] | `[]` | No | Up to 256 additional proxy IPs, CIDRs, or DNS names allowed to supply forwarding headers. Private and loopback peers are trusted by default. DNS names are refreshed every five minutes. |
| `server.trusted_proxies.client_ip_header` | string | `auto` | No | Selects `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, or `X-Client-IP`; pin to the header your front proxy overwrites or appends. |
| `server.security.allowlist` | array[object] | `[]` | No | Trusted IP entries that bypass IP enforcement and rate limits, but never authentication, authorization, or CSRF checks. |
| `server.security.allowlist[].cidr` | CIDR string | required | No | IP address or network range trusted by the allowlist entry. |
| `server.security.allowlist[].description` | string | empty | No | Operator label for the allowlist entry. |
| `server.security.account_lockout.soft_lock_attempts` / `.soft_lock_window` / `.soft_lock_duration` | integer / duration / duration | `5` / `15m` / `15m` | No | Failed-login threshold, rolling window, and duration for a soft account lock. |
| `server.security.account_lockout.hard_lock_attempts` / `.hard_lock_window` / `.hard_lock_duration` | integer / duration / duration | `10` / `1h` / `1h` | No | Failed-login threshold, rolling window, and duration for a hard account lock. |
| `server.security.account_lockout.permanent_lock_attempts` / `.permanent_lock_window` | integer / duration | `15` / `24h` | No | Failed-login threshold and rolling window for a permanent account lock. |
| `server.security.password.min_length` | integer | `8` | No | Minimum permitted account password length. |
| `server.security.password.require_uppercase` / `.require_lowercase` / `.require_number` / `.require_special` | boolean | `false` | No | Optional password character-class requirements. |
| `server.security.password.max_age_days` / `.history_count` | integer | `0` / `0` | No | Password expiration age and number of prior passwords rejected for reuse; zero disables each policy. |
| `server.security.mfa.enabled` | boolean | `false` | No | Requires multi-factor authentication according to the configured methods and account policy. |
| `server.security.mfa.methods` | array[string] | `[totp]` | No | Allowed MFA methods. |
| `server.security.ip_block.enabled` / `.escalation` | boolean | `true` / `true` | No | Enables IP blocking and increasing durations after repeated enforcement events. |
| `server.security.ip_block.first_duration` / `.max_duration` | duration | `1h` / `168h` | No | Initial and maximum duration of an IP block. |
| `server.security.ip_blocks.history_retention_days` | integer | `90` | No | Days to retain released and expired IP-block history; active and permanent blocks are never purged. |
| `server.security.reports.retention_days` | integer | `365` | No | Days after closure to retain security disclosure reports; open reports are retained. |
| `server.security.tokens.default_expiry` / `.max_expiry` / `.rotation_reminder` | duration or `0` | `0` / `365d` / `90d` | No | Default token lifetime, maximum permitted lifetime, and rotation reminder interval. |
| `server.security.blocklists.enabled` / `.auto_update` | boolean | `true` / `true` | No | Enables IP/domain blocklist enforcement and scheduled source refreshes. |
| `server.security.blocklists.action` | string | `reject` | No | Rejects matches with HTTP 403 (`reject`) or silently closes the connection (`drop`). |
| `server.security.blocklists.reject_message` | string | empty | No | Optional replacement text for the translated forbidden response. |
| `server.security.blocklists.log_blocked` | boolean | `true` | No | Logs requests rejected by blocklist enforcement. |
| `server.security.blocklists.extra_sources[].id` / `.type` / `.url` / `.format` / `.enabled` | string / string / URL / string / boolean | required / required / required / `auto` / `true` | No | Defines a downloaded blocklist source, its entry type and format, and whether it is active. |
| `server.healthz.root.enabled` | boolean | `false` | No | Mounts `/healthz` as an exact content-negotiated alias of `/server/healthz`. |
| `server.geoip.enabled` | boolean | `true` | No | Enables country lookups and country blocking. Missing databases and lookup errors fail open. |
| `server.geoip.deny_countries` | array[string] | `[]` | No | Uppercase ISO 3166-1 alpha-2 country codes to block. |
| `server.geoip.allow_countries` | array[string] | `[]` | No | If set, only these countries pass; this takes precedence over the deny list. |
| `server.geoip.presets` | map | `{}` | No | Operator-authored country code lists; presets never apply until selected and reviewed. |
| `server.rate_limit.read` | object | `120` requests / `60` seconds | No | Per-client read requests; valid authenticated tokens or sessions get an independent identity. |
| `server.rate_limit.read.requests` / `.window` | integer | `120` / `60` | No | Read request limit and window length in seconds. |
| `server.rate_limit.write` | object | `10` requests / `60` seconds | No | Per-client write requests. |
| `server.rate_limit.write.requests` / `.window` | integer | `10` / `60` | No | Write request limit and window length in seconds. |
| `server.rate_limit.health` | object | `120` requests / `60` seconds | No | Per-client health and status requests. |
| `server.rate_limit.health.requests` / `.window` | integer | `120` / `60` | No | Health and status request limit and window length in seconds. |
| `server.rate_limit.global_burst` | integer | `240` | No | Per-client ceiling across endpoint classes. |
| `server.rate_limit.strict` | object | `10` requests / `900` seconds | No | Strict token and restore operations. |
| `server.rate_limit.strict.requests` / `.window` | integer | `10` / `900` | No | Strict-operation request limit and window length in seconds. |
| `server.rate_limit.auth_failures.requests` / `.window` | integer | `5` / `900` | No | Per-client authentication failure limit and window length in seconds. |
| `server.rate_limit.auth.*` | varies by setting | login `5/900`, reset `3/3600`, registration `5/3600`, upload `10/3600` | No | Additional limits for sensitive authentication and upload routes. |
| `server.rate_limit.auth.login.requests` / `.window` | integer | `5` / `900` | No | Per-client login failure limit and window length in seconds. |
| `server.rate_limit.auth.password_reset.requests` / `.window` | integer | `3` / `3600` | No | Per-client password-reset limit and window length in seconds. |
| `server.rate_limit.auth.registration.requests` / `.window` | integer | `5` / `3600` | No | Per-client registration limit and window length in seconds. |
| `server.rate_limit.auth.file_upload.requests` / `.window` | integer | `10` / `3600` | No | Per-client file-upload limit and window length in seconds. |
| `server.seo.feed.max_items` | integer | `50` | No | Entries in public Atom/RSS feeds; range 1–200. |
| `server.seo.feed.title` | string | empty | No | Channel title, defaulting to `usenexus`. |
| `server.seo.keywords` | array[string] | `[]` | No | Keywords included in generated page metadata. |
| `server.seo.author` | string | empty | No | Author or organization included in generated metadata. |
| `server.seo.og_image` | string | empty | No | OpenGraph image URL, data URI, or asset filename used for social sharing. |
| `server.seo.twitter_handle` | string | empty | No | Twitter handle used for card attribution. |
| `server.seo.title_separator` | string | ` - ` | No | Separator between the page title and tagline. |
| `server.seo.meta_tags` | map[string]string | `{}` | No | Additional escaped metadata entries; generated names are ignored. |
| `server.seo.canonical` | string | empty | No | HTTPS origin used instead of the request origin in canonical and OpenGraph URLs. |
| `server.seo.noindex` | boolean | `false` | No | Marks every page `noindex,nofollow` and adds the matching response header. |
| `server.seo.verification.google` / `.bing` / `.yandex` / `.baidu` / `.pinterest` / `.facebook` | string | empty | No | Validated search-engine and service verification codes. Empty values emit no tag; custom verification tags use `.verification.custom[]` objects with exactly one `name` or `property` and a non-empty `content` value up to 256 characters. |
| `server.seo.sitemap.max_urls` | integer | `50000` | No | Maximum URLs per sitemap file; accepts values from 1 through the protocol limit of 50,000 and generates a sitemap index when the full set is larger. |
| `server.seo.sitemap.include_images` | boolean | `false` | No | Sitemap image inclusion setting; image URL extraction is not implemented yet. |
| `server.seo.opengraph.enabled` / `.type` / `.site_name` | boolean / string / string | `true` / `website` / empty | No | Controls OpenGraph tags, their content type, and site name (empty uses the branding title). |
| `server.seo.twitter.enabled` / `.card` / `.creator` | boolean / string / string | `true` / `summary_large_image` / empty | No | Controls Twitter card tags, card style, and creator handle. |
| `server.admin_path` | string | `administration` | No | Lowercase path segment of 2–32 letters, digits, or hyphens; reserved or conflicting values fall back to `administration` with a warning. |
| `server.session.admin.cookie_name` / `.user.cookie_name` | varies by setting | `admin_session` / `user_session` | No | Names of the administrator and regular-user session cookies. |
| `server.session.admin.max_age` / `.user.max_age` | varies by setting | `30d` / `7d` | No | Absolute session lifetime; accepts Go duration units and day notation. |
| `server.session.admin.idle_timeout` / `.user.idle_timeout` | varies by setting | `24h` / `24h` | No | Session expires after this period without activity. |
| `server.session.extend_on_activity` | boolean | `true` | No | Refreshes the inactivity timer after authenticated requests, without extending absolute expiry. |
| `server.session.secure` | string | `auto` | No | Cookie Secure policy: `auto`, `true`, or `false`. |
| `server.session.http_only` | boolean | `true` | No | Prevents browser scripts from reading session cookies. |
| `server.session.same_site` | string | `strict` | No | Cookie policy: `strict`, `lax`, or `none`; `none` requires `server.session.secure: true`. |
| `server.api_version` | string | `v1` | No | Version segment used by HTTP API routes. |
| `server.metrics.enabled` | boolean | `true` | No | Enables internal Prometheus, Grafana, and Loki endpoints. |
| `server.metrics.root.enabled` | boolean | `true` | No | Enables `/metrics[/{service}]` aliases; `/server/metrics` stays available when disabled. |
| `server.metrics.auth.tokens.*` | varies by setting | generated | No | Per-service bearer credentials stored in `secrets.yml`; never put live tokens in `server.yml`. |
| `server.metrics.auth.allow_unauthenticated` | boolean | `false` | No | Skips metrics token checks; only use behind a trusted firewall. |
| `server.metrics.include_system` / `.include_runtime` | boolean | `true` | No | Controls host CPU, memory, data-directory disk, process, and Go runtime metric families. |
| `server.metrics.loki.max_entries` / `.max_age` | varies by setting | `1000` / `1h` | No | Bounds the in-memory sanitized log buffer. The separate optional outbound Loki sink is configured under `server.logs.remote.loki`; status endpoints never return log content or sink details. |
| `server.metrics.duration_buckets` / `.size_buckets` | array[number] | standard buckets | No | Histogram buckets for HTTP request duration and size metrics. |
| `server.logs.level` | string | empty (follows run mode) | No | Minimum application log level; production defaults to `info`, development/debug to `debug`. |
| `server.logs.defaults.custom` | string | empty | No | Custom access-log format inherited by a log kind configured with `format: custom`. |
| `server.logs.defaults.rotate` / `.keep` | string | `weekly,50MB` / `none` | No | Rotation and retention policy inherited by log kinds without an override. |
| `server.logs.access.format` / `.rotate` | string | `apache` / `monthly` | No | HTTP access-log format and rotation schedule. |
| `server.logs.server.format` / `server.logs.error.format` | string | `text` / `text` | No | Format for application event and error log files. |
| `server.logs.audit.enabled` / `.filename` / `.format` / `.rotate` / `.keep` / `.compress` | boolean / string / string / string / string / boolean | `true` / `audit.log` / `json` / `daily` / `none` / `false` | No | Controls the machine-readable audit file and its rotation, retention, and compression. |
| `server.logs.audit.group` | string | empty | No | System-mode group allowed to read the audit log; ignored in user mode. |
| `server.logs.audit.events.{authentication,configuration,security,tokens,users,backup,server,cluster}` | boolean | `true` | No | Enables or disables recording of the corresponding audit event category. |
| `server.logs.audit.events.token_usage` | boolean | `false` | No | Enables audit records for API token use. |
| `server.logs.audit.mask_usernames` | boolean | `false` | No | Masks usernames in audit records. |
| `server.logs.audit.include_user_agent` | boolean | `true` | No | Includes the request user-agent in audit records. |
| `server.logs.security.format` | string | `fail2ban` | No | Security-log format: `fail2ban`, `syslog`, `cef`, `json`, or `text`. |
| `server.logs.debug.enabled` / `.format` | boolean / string | `false` / `text` | No | Controls the troubleshooting log, disabled by default, and its text or JSON format. |
| `server.logs.{access,server,error,security,debug}.enabled` | boolean or unset | enabled by default, except debug | No | Enables the corresponding local log file; unset inherits that log kind's built-in setting. |
| `server.logs.{access,server,error,security,debug}.{custom,rotate,keep,compress}` | varies by setting | inherited defaults; compression `false` | No | Per-kind custom format, rotation, retention, and compression overrides. |
| `server.logs.remote.loki.enabled` / `.push_url` / `.tenant_id` | boolean / URL / string | `false` / empty / empty | No | Enables asynchronous Loki delivery and configures its push endpoint and tenant. |
| `server.logs.remote.loki.auth.type` | string | `none` | No | Loki authentication mode: `none`, `bearer`, or `basic`. |
| `server.logs.remote.loki.auth.bearer_token` / `.username` / `.password` | secret string | empty | No | Loki bearer or Basic credentials stored in `secrets.yml`. |
| `server.logs.remote.loki.labels` | map[string]string | `{service: usenexus, environment: ""}` | No | Low-cardinality labels attached to Loki streams. |
| `server.logs.remote.loki.batch_size` / `.flush_interval` / `.queue_capacity` | integer / duration / integer | `1000` / `1s` / `10000` | No | Bounds remote Loki batch size, flush cadence, and queued events. |
| `server.logs.remote.syslog.enabled` / `.address` / `.transport` | boolean / host:port / string | `false` / empty / `udp` | No | Enables remote RFC 5424 syslog delivery and selects the collector and transport (`udp`, `tcp`, or `tls`). |
| `server.logs.remote.syslog.app_name` / `.facility` | string | `usenexus` / `user` | No | Sets the syslog APP-NAME and facility. |
| `server.logs.remote.syslog.tls.verify_peer` | boolean | `true` | No | Verifies the remote syslog TLS certificate and host name. |
| `server.logs.remote.syslog.tls.ca_file` / `.client_cert_file` / `.client_key_file` | path | empty | No | Optional CA and mutual-TLS client files resolved under `{config_dir}/ssl/`. |
| `server.mode` | string | `production` | No | Effective mode priority is `--mode`, `MODE`, `server.mode`, then `production`. `dev`/`devel` normalize to `development`; `prod` normalizes to `production`. |
| `server.baseurl` | string | `/` | No | URL path prefix used when mounting application routes behind a reverse proxy. |
| `server.compression.enabled` | boolean | `true` | No | Enables response compression for the configured MIME types. |
| `server.compression.level` | integer | `5` | No | Compression level from 1 through 9. |
| `server.compression.types` | array[string] | `[text/html, text/css, text/javascript, application/json, application/xml]` | No | MIME types eligible for response compression. |
| `server.limits.max_body_size` | string | `10MB` | No | Maximum accepted HTTP request body size. |
| `server.limits.max_active_requests` | integer or unset | unset (CPU-scaled) | No | Maximum simultaneous active requests; when unset, the limit scales with logical CPU count. |
| `server.limits.read_timeout` / `.write_timeout` / `.idle_timeout` | duration | `30s` / `30s` / `120s` | No | HTTP server connection timeouts. |
| `server.update.branch` | string | `stable` | No | Release channel used by update checks. |
| `server.update.auto_install` / `.defer_days` | boolean / integer | false / 0 | No | Update installation policy and administrator deferral period. |
| `server.update.cli_min_version` / `.agent_min_version` | string | empty | No | Optional minimum supported client versions. |
| `server.backup.encryption.enabled` | boolean | false | No | Enables encrypted backup archives; the password is held in `secrets.yml`. |
| `server.backup.retention.max_backups` / `.keep_weekly` / `.keep_monthly` / `.keep_yearly` | integer | `1` / `0` / `0` / `0` | No | Backup retention counts by frequency. |
| `server.backup.retention.max_total_size` | size or percentage | `10%` | No | Maximum total backup storage allocation. |
| `server.restore.max_file_size` / `.max_ratio` | size / integer | `512M` / `100` | No | Per-file extraction limit and maximum expansion ratio. |
| `server.import.max_archive_size` / `.max_expanded_size` / `.max_files` / `.max_file_size` / `.max_ratio` | varies by setting | `1G` / `4G` / `10000` / `512M` / `100` | No | Limits archive-based import and extracted source files. |
| `server.maintenance.cleanup.disk_threshold` / `.log_retention_days` | integer | `90` / `7` | No | Disk usage threshold and log retention used by maintenance cleanup. |
| `server.maintenance.self_healing.retry_interval` / `.max_attempts` | duration / integer | `30s` / `0` | No | Database recovery retry interval and maximum failed attempts; `0` retries indefinitely. When configured, email notifies `server.contact.admin.email` if recovery attempts are exhausted or operation resumes after recovery. |
| `server.compliance.*` | boolean map | supported frameworks default false | No | Per-framework compliance declarations, including GDPR, CCPA, HIPAA, SOC 2, PCI DSS, ISO 27001, FedRAMP, LGPD, PIPEDA, APPI, and PDPA. |
| `server.orgs.enabled` / `.creation.mode` / `.profile.default_visibility` / `.members.default_role` / `.members.require_2fa` / `.members.allow_invites` | varies by setting | true / `open` / `public` / `member` / false / true | No | Organization creation, profile visibility, member role, MFA, and invitations. |
| `server.fqdn` | string | empty | No | NNTP greeting hostname and certificate hostname check; required for automatic certificate discovery. |
| `server.url_detection.learning` | boolean | `true` | No | Enable domain learning from trusted proxies. |
| `server.url_detection.min_samples` | integer | `3` | No | Trusted-proxy requests a learned host needs before wildcard inference; explicit `DOMAIN` entries need no samples. |
| `server.url_detection.sample_window` | duration | `5m` | No | Time window used for URL domain pattern analysis. |
| `server.url_detection.log_changes` / `.live_reload` | boolean | `true` / `true` | No | Log domain changes and apply URL settings without restart. |
| `server.public_origin` | string | empty | No | Fixed origin for account activation links. Must be HTTPS for public hosts; HTTP is allowed for local or overlay hosts. When empty, the first valid `DOMAIN` host uses the scheme resolved by the URL settings logic. |
| `server.ssl.enabled` | boolean | `false` | Yes | Enables NNTPS and STARTTLS on NNTP and inbound SMTP when a valid certificate is available; in single-port mode it also selects HTTPS on a non-443 port. |
| `server.ssl.cert` / `server.ssl.key` | varies by setting | empty | Yes | Optional certificate and key paths; relative paths resolve under the config directory's `ssl/` folder. Configure both or neither. |
| `server.ssl.min_version` | string | `TLS1.2` | Yes | Minimum TLS version for NNTPS (`TLS1.2` or `TLS1.3`). |
| `server.ssl.letsencrypt.enabled` / `.email` / `.challenge` / `.staging` | varies by setting | `false` / empty / `http-01` / `false` | No | Enables automatic certificate management, its contact address, challenge type, and staging directory. |
| `server.ssl.letsencrypt.domains` | array[string] | `[]` | No | Up to 100 unique certificate host names. Empty uses the resolved server FQDN followed by valid `DOMAIN` values. A configured list is applied at the next issuance or renewal. |
| `server.ssl.letsencrypt.dns_provider` | string | empty | No | Lego DNS provider used only with `dns-01`; DNS credentials are stored in `secrets.yml` and edited through the separate credential endpoint. |
| `server.ssl.letsencrypt.dns_credentials` | map[string]string | empty | No | Provider-specific DNS challenge credentials stored in `secrets.yml`. |
| `server.privacy.data.sold` | boolean | `false` | No | Selects the privacy page's data-use language. |
| `server.privacy.data.stored_on_server` | boolean | `true` | No | States whether data is stored on this server. |
| `server.privacy.data.sharing` | array[object] | three built-in disclosures | No | Deployment-configured sharing disclosures shown on `/server/privacy`. |
| `server.privacy.retention.period` | string | account retention text | No | Retention statement shown on `/server/privacy`. |
| `server.privacy.retention.export_available` / `.deletion_available` | varies by setting | `true` | No | States whether account export and deletion are available. |
| `server.privacy.cookies.*` | varies by setting | category settings | No | Cookie category availability and descriptions shown on `/server/privacy`. |
| `server.privacy.third_party.services` | array[object] | empty | No | Additional services, purposes, data sent, and policy URLs shown on `/server/privacy`. |
| `server.privacy.data.sharing[].condition` / `.when` / `.data` | string | analytics, email, and user-initiated entries | No | Describes when data may be shared and which data is involved for each disclosure. |
| `server.privacy.consent.show_until_acknowledged` | boolean | `true` | No | Shows the public consent banner until a valid consent cookie exists; preferences remain available when hidden. |
| `server.privacy.consent.message` / `.message_if_sold` | string | built-in unsold / sold disclosure text | No | Consent banner copy selected according to `server.privacy.data.sold`. |
| `server.privacy.consent.policy.text` / `.url` / `.version` | string | `Privacy Policy` / `/server/privacy` / `1` | No | Policy label, link and version recorded with consent updates. |
| `server.privacy.consent.buttons.decline` / `.accept` | string | `Decline` / `I Agree` | No | Labels for the consent decline and accept actions. |
| `server.privacy.consent.show_preferences` | boolean | `true` | No | Shows the link for managing granular cookie preferences. |
| `server.privacy.consent.preferences_text` | string | `Manage Preferences` | No | Label for the cookie preference management link. |
| `server.privacy.cookies.essential.enabled` / `.preferences.enabled` / `.analytics.enabled` | boolean | `true` | No | Category defaults; essential cookies are always required, while optional categories remain opt-in until consent. |
| `server.privacy.cookies.{category}.description` | string | built-in category description | No | Explains the purpose of the essential, preferences, or analytics cookie category. |
| `server.privacy.cookies.analytics.description_suffix_not_sold` / `.description_suffix_sold` | string | built-in not-sold / sold disclosure | No | Adds the matching analytics data-sharing notice according to `server.privacy.data.sold`. |
| `server.privacy.third_party.services[].name` / `.purpose` / `.data_sent` / `.policy_url` | string | empty | No | Names an additional service and documents its purpose, data sent, and policy link. |
| `server.tracking.type` | string | empty | No | Selects an analytics provider; empty or `none` disables tracking. |
| `server.tracking.id` | string | empty | No | Provider-specific tracking, site, or beacon identifier. |
| `server.tracking.url` | string | empty | No | Provider endpoint for self-hosted analytics or providers that accept a custom URL. |
| `server.branding.title` | string | `usenexus` | No | Application title shown in page chrome and metadata. |
| `server.branding.tagline` / `.description` | string | empty | No | Optional application tagline and description used in public presentation and metadata. |
| `server.branding.favicon` / `.logo` | string | empty | No | Favicon and logo references; accepted values include HTTPS URLs, bounded data URIs, or asset filenames. |
| `server.branding.content.{header,about,privacy,footer,terms}.format` | string | `md` for page content; `html` for header/footer | No | Selects the content format for the corresponding operator-authored page or chrome block. |
| `server.branding.content.{header,about,privacy,footer,terms}.body` | string or map[string]string | empty | No | Supplies the content body, optionally localized by language with `default` fallback. |
| `server.contact.{admin,security,abuse,general}.email` | string | empty except security: `security@{fqdn}` | No | Contact mailbox for the corresponding operational or disclosure role. |
| `server.contact.dpo.name` / `.email` | string | empty | No | Data-protection officer name and contact mailbox. |
| `server.contact.{role}.webhooks.{telegram,discord,slack,generic}` | URL string | empty | No | Optional role-specific webhook destinations for notification summaries; transports are skipped for Tor and I2P requests. |
| `server.contact.{role}.webhooks.{telegram,discord,slack,generic}_secret` | secret string | generated when its webhook URL is set | No | Per-destination HMAC-SHA256 signing secret stored in `secrets.yml`; read it there to configure the receiving service. |
| `server.pages.help.content` | map[string]string | built-in project help | No | Project-specific Markdown content appended to the standard help page, localized by language. |
| `server.pages.help.mcp` | string | empty | No | Project section appended after the standard MCP help sections; the project must populate it with real tools and their use. |
| `server.pages.contact.enabled` / `.captcha` / `.captcha_site_key` | boolean / string / string | `true` / `simple` / empty | No | Enables the contact form and selects its CAPTCHA provider and public site key. |
| `server.pages.contact.success_message` | string | built-in success message | No | Confirmation shown after a contact submission is accepted. |
| `server.pages.contact.captcha_secret_key` | secret string | empty | No | Private CAPTCHA provider key stored in `secrets.yml`; unused by the built-in simple challenge. |
| `server.pages.contact.antispam.honeypot` | boolean | `true` | No | Silently drops submissions that fill the hidden honeypot field. |
| `server.pages.contact.antispam.min_fill_seconds` / `.max_age_seconds` | integer seconds | `3` / `43200` | No | Minimum form-open time and maximum validity of a rendered form. |
| `server.pages.contact.antispam.per_ip` / `.per_email` / `.global` | integer | `5` / `3` / `60` | No | Accepted submission limits per IP, sender email, and globally in the configured window. |
| `server.pages.contact.antispam.window` | duration | `1h` | No | Window for contact-form submission limits and strike tracking. |
| `server.pages.contact.antispam.max_links` | integer | `10` | No | Maximum links allowed in free-text fields; links must target this site. |
| `server.pages.contact.antispam.reject_markup` | boolean | `true` | No | Rejects markup, encoded angle brackets, and BBCode in plain-text fields. |
| `server.pages.contact.antispam.blocked_words` / `.blocked_email_domains` | array[string] | `[]` | No | Case-insensitive rejected text fragments and sender email domains. |
| `server.pages.contact.antispam.strikes` / `.ban_hours` | integer | `3` / `24` | No | Rejection count before a client IP is blocked from the form and the resulting ban duration. |
| `server.pages.contact.antispam.review_min_seconds` / `.review_max_seconds` | integer seconds | `2` / `900` | No | Minimum display time for the review step and validity of its confirmation token. |
| `server.pages.contact.antispam.duplicate_window_hours` | integer hours | `24` | No | Drops identical submissions from the same sender during this period. |
| `server.branding.content.about` / `.privacy` / `.terms` | object | empty | No | Optional entries in the merged configuration; each has a `format` (`md`, `html`, or `txt`) and a `body` string or language map. About and privacy extend built-in content; terms replaces it. Bodies resolve the request language, then `default`, and are sanitized before rendering. |
| `server.branding.content.header` / `.footer` | object | empty | No | Optional HTML entries in the merged configuration with `format: html` and a string or language-map `body`; header extends the public header and footer controls the optional custom footer block. |
| `web.ui.theme` / `web.ui.accent` | varies by setting | `dark` / empty | No | Merged configuration settings. Theme is `dark`, `light`, or `auto`. Accent accepts `#RRGGBB`; usenexus derives separate WCAG 4.5:1 primary colors for dark and light backgrounds and generates their tinted backgrounds in `/static/css/runtime.css`. Invalid accent values are ignored with a warning and use the built-in palette. |
| `nntp.address` | string | `0.0.0.0` | No | Plain NNTP bind address. |
| `nntp.port` | integer | `119` | No | Set to `0` to disable plain NNTP. |
| `nntp.tls_port` | integer | `563` | No | Requires `server.ssl.enabled: true` and a valid certificate. |
| `nntp.mode` | string | `both` | No | `feeder` keeps the NNTP listener available for authenticated peer feeds and rejects direct reader commands. |
| `nntp.peer_max_age` | duration | `720h` | No | Peer articles older than this duration are rejected. |
| `nntp.peer_articles_per_minute` | integer | `60` | No | Per authenticated peer connection; exceeding the limit starts a one-minute temporary hold. |
| `nntp.peer_bytes_per_minute` | integer | `10485760` | No | Maximum accepted article bytes per authenticated peer connection per minute; exceeding it starts a one-minute temporary hold. |
| `nntp.max_connections` | integer | `256` | No | Enforced server-wide connection cap. |
| `nntp.max_connections_per_ip` | integer | `10` | No | Per-source connection limit. |
| `nntp.auth_required_for_post` | boolean | `true` | No | Unauthenticated POST is refused. AUTHINFO USER/PASS works on encrypted NNTP sessions (STARTTLS or NNTPS) and checks verified, unsuspended regular-user records. Create accounts through the web registration and invitation flows. |
| `nntp.auth_required_for_read` | boolean | `false` | No | When enabled, NNTP content commands require authentication. Authenticate after STARTTLS or over NNTPS; plaintext NNTP cannot authenticate. |
| `smtp_in.address` | string | `0.0.0.0` | No | Inbound SMTP bind address. |
| `smtp_in.port` | integer | `25` | No | Bind failure falls back to port 2525 and then an OS-assigned port. Set to `0` to disable. |
| `smtp_in.require_starttls` | boolean | `false` | No | Refuses mail transactions until STARTTLS has completed; requires `server.ssl.enabled: true`. |
| `smtp_in.auth_enabled` | boolean | `false` | No | Enables SMTP AUTH PLAIN for verified regular users, only after TLS. Requires `server.ssl.enabled: true`. |
| `smtp_in.require_auth` | boolean | `false` | No | Requires successful SMTP AUTH before accepting MAIL FROM; requires `auth_enabled`. |
| `smtp_in.max_message_size` | integer | `10485760` | No | Maximum complete inbound message size in bytes (10 MiB). |
| `smtp_in.max_recipients` | integer | `50` | No | Maximum accepted list recipients per SMTP transaction. |
| `smtp_in.max_connections` | integer | `256` | No | Maximum concurrent inbound SMTP connections. |
| `server.notifications.email.smtp.host` | string | empty | No | Outbound relay hostname. Empty triggers first-run detection across loopback, Docker gateway, default gateway, FQDN, global IPv4, `mail.{fqdn}`, and `smtp.{fqdn}` candidates. |
| `server.notifications.webui.position` | string | `top-right` | No | Toast position: `top-right`, `top-left`, `bottom-right`, or `bottom-left`. |
| `server.notifications.webui.duration` / `.warning_duration` | integer | `3` / `5` seconds | No | Success/info and warning toast dismissal; `0` keeps the toast until dismissed. Error toasts remain manual. |
| `server.notifications.database_error.enabled` / `.failures` / `.repeat` | varies by setting | `true` / `3` / `24h` | No | Consecutive failed database probes and repeat interval for alerting. |
| `server.notifications.disk_low.enabled` / `.threshold_percent` / `.repeat` | varies by setting | `true` / `85` / `24h` | No | Used-space alert policy for the volumes holding data, logs, and backups. |
| `server.notifications.ssl_expiring` / `.ssl_expiring_days` | varies by setting | `true` / `7` | No | Certificate expiry email policy and reminder threshold (`1`, `3`, or `7` days). |
| `server.notifications.ssl_renewal_failed` | boolean | `true` | No | Sends a notification when an automatic certificate renewal fails. |
| `server.notifications.email.events` | map[string]boolean | event-specific defaults | No | Server-wide email event switches; `database_recovered` is enabled by default and personal administrator preferences may further restrict delivery. |
| `server.notifications.backup_success` / `.backup_failure` / `.security_alerts` / `.update_available` | boolean | `false` / `true` / `true` / `false` | No | Server-wide event email defaults; personal administrator preferences may further restrict delivery. |
| `server.notifications.retention_days` | integer | `30` | No | Keeps WebUI notification records for 1–3650 days; the daily security cleanup removes expired records. |
| `server.notifications.email.smtp.port` | integer | `587` | No | Outbound relay port. Detection checks 25, 465, then 587. Port 465 selects implicit TLS in `auto` mode. Invalid numeric/range values fall back to 587 with a warning. |
| `server.notifications.email.smtp.username` / `.password` | varies by setting | empty | No | Optional relay credentials; the SMTP password is stored in `secrets.yml`, and authentication is sent only after TLS is established. |
| `server.notifications.email.smtp.tls` | string | `auto` | No | `auto`, `starttls`, `tls`, or `none`; auto uses implicit TLS on 465 and STARTTLS when offered on other ports. Unknown values fall back to `auto` with a warning. |
| `server.notifications.email.from.name` / `.email` | varies by setting | app name / `no-reply@{fqdn}` | No | Outbound From display name and mailbox. Email enables only after a successful startup handshake. |
| `server.scheduler.timezone` | string | `America/New_York` | No | IANA time zone used for cron schedules. The scheduler embeds zone data for minimal containers. |
| `server.scheduler.catch_up_window` | duration | `1h` | No | Runs a missed task at startup when it is no more than this old. Must be a positive duration. |
| `server.scheduler.tasks.{task}.schedule` | varies by setting | per-task schedule | No | Five-field cron (Sunday is `0` or `7`), `@hourly`, `@daily`, `@weekly`, `@monthly`, or `@every` seconds, minutes, or hours. |
| `server.scheduler.tasks.{task}.enabled` | varies by setting | per-task setting | No | Enables or disables a configurable task. Critical maintenance tasks cannot be disabled. |
| `server.scheduler.tasks.{task}.retry_on_fail` / `.retry_delay` | varies by setting | false / task-specific | No | Enables bounded retries for supported tasks; retry delay is a positive duration. |
| `server.scheduler.tasks.article_expiry` | object | `schedule: "0 1 * * *", enabled: true` | No | Daily removal of articles past every associated group's retention period; `retention_days: 0` keeps articles indefinitely. |
| `server.scheduler.tasks.database_check` | object | `schedule: "@every 1m", enabled: true` | No | Probes the database write and read handles; drives the configured database connection alerts. |
| `server.scheduler.tasks.disk_check` | object | `schedule: "@every 5m", enabled: true` | No | Checks each distinct volume containing data, logs, or backups and drives disk-space alerts. |
| `server.features.custom_domains.*` | varies by setting | see defaults above | No | Controls owner limits, supported hostname types, verification TTL, SSL requirement, certificate renewal window, and reserved/blocked domains. See [custom domains](custom-domains.md). |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | string | unset | No | Init-only first-run values for `server.notifications.email`; later environment changes do not override saved settings. `SMTP_PASSWORD` is stored in `secrets.yml`. |
| `server.users.enabled` | boolean | `true` | No | Enables subscriber accounts and `/users/*` self-service routes. |
| `server.users.registration.mode` | string | `open` | No | `open` allows self-registration; `private` hides public registration while retaining admin-issued invites. |
| `server.users.registration.require_email_verification` | boolean | `true` | No | Requires one-time email verification when outbound SMTP is configured and passes its startup handshake. Without working SMTP, email is disabled and registration skips verification. |
| `server.users.registration.allowed_domains` | array[string] | `[]` | No | Optional exact or parent domains allowed during public registration and admin invitations. |
| `server.users.registration.blocked_domains` | array[string] | `[]` | No | Domains rejected during public registration and admin invitations. |
| `server.users.registration.invite_expiration_days` | integer | `7` | No | Lifetime of admin-issued user invitations. |
| `server.users.roles.available` | array[string] | `[admin, moderator, user]` | No | Built-in regular-user roles plus any configured custom role slugs. All three built-ins are required. |
| `server.users.roles.default` | string | `user` | No | Role assigned to new regular-user accounts; it must appear in `available`. |
| `server.users.roles.permissions` | map | `{}` | No | Permission arrays for custom roles only; accepted permissions are `read`, `write`, `delete`, and `moderate`. |
| `auth.password_reset_ttl` | duration | `1h` | No | Lifetime of one-time password reset links. |
| `auth.partial_session_ttl` | duration | `5m` | No | Lifetime of the hashed, single-use continuation token while login awaits second-factor verification. |
| `server.database.driver` | string | `sqlite` | Yes | Database driver. The URL scheme selects the driver when `server.database.url` is configured. |
| `server.database.url` | string | empty | Yes | Database connection URL. `DATABASE_URL` can seed this value on first run. |
| `server.database.host` | string | empty | Yes | Database host, Unix socket, or SQLite path used with separate connection settings. |
| `server.database.port` | integer | driver default | Yes | Database server port; defaults to 5432 for PostgreSQL, 3306 for MySQL/MariaDB, and 1433 for SQL Server. |
| `server.database.name` | string | empty | Yes | Database name used with separate connection settings. |
| `server.database.username` | string | empty | Yes | Database user name used with separate connection settings. |
| `server.database.password` | secret string | empty | Yes | Database password, stored in `secrets.yml`. |
| `server.database.sslmode` | string | empty | Yes | Database TLS mode. `disable`, `prefer`, `require`, `verify-ca`, and `verify-full` are supported where the driver supports them; `allow` is treated as `prefer`. A TLS CA file selects `verify-full` when no mode is set. |
| `server.database.ssl_ca` / `.ssl_cert` / `.ssl_key` | path | empty | Yes | Paths are relative to `config_dir/ssl`. The CA file selects certificate and host verification by default; client certificate and key must be set together. Referenced files are included in backups. libSQL ignores `ssl_ca` with one warning because its driver cannot use a per-connection trust store. |
| `server.database.token` | secret string | empty | Yes | libSQL authentication token, stored in `secrets.yml`. |
| `server.database.cache.path` | path | `{data_dir}/db/cache.db` | Yes | Private SQLite mirror for remote database deployments; the file is mode `0600` in a `0700` directory. A completed snapshot allows degraded reads and journaled writes during a remote outage. |
| `server.database.cache.sync_interval` | duration | `30s` | Yes | Positive interval for full-table mirror refresh and retrying journal replay after connectivity returns. |
| `server.database.cache.max_age` | duration | `1h` | Yes | Positive maximum mirror age. A stale mirror is bypassed while the remote database is reachable; it is served during degraded operation. |
| `server.cache.type` | string | `memory` | Yes | Cache backend (`none`, `memory`, `valkey`, or `redis`). Cluster and mixed deployments require `valkey` or `redis`. |
| `server.cache.url` | string | empty | Yes | Cache connection URL; credentials in the URL are stored in `secrets.yml`. |
| `server.cache.host` | string | `localhost` | Yes | Cache host used with separate connection settings. |
| `server.cache.port` | integer | `6379` | Yes | Cache server port. |
| `server.cache.db` | integer | `0` | Yes | Cache database index. |
| `server.cache.username` | string | empty | Yes | Cache ACL user name. |
| `server.cache.password` | secret string | empty | Yes | Cache password, stored in `secrets.yml`. |
| `server.cache.tls` | boolean or unset | unset | Yes | Explicitly enables or disables TLS for separate connection settings; `rediss://` and `valkeys://` URLs enable TLS. |
| `server.cache.tls_skip_verify` | boolean or unset | unset | Yes | Controls TLS certificate verification. TLS skips verification by default; a CA file selects verification unless this setting explicitly selects otherwise. |
| `server.cache.tls_ca` / `.tls_cert` / `.tls_key` | path | empty | Yes | Cache TLS CA and client certificate/key paths under `config_dir/ssl`; client certificate and key must be set together. A CA file selects verified TLS. |
| `server.cache.pool_size` / `.min_idle` | integer | `10` / `2` | Yes | Maximum connection pool size and minimum idle connections. |
| `server.cache.timeout` | duration | `5s` | Yes | Cache connection timeout. |
| `server.cache.prefix` | string | `usenexus:` | Yes | Prefix applied to cache keys. |
| `server.cache.ttl` | duration | `1h` | Yes | Default cache entry lifetime. |
| `server.cache.cluster` / `.cluster_nodes` | boolean / array[string] | false / `[]` | Yes | Enables Redis/Valkey Cluster and lists its seed nodes. |
| `server.csrf.enabled` / `.secure` / `.exempt_paths` | boolean / `auto\|true\|false` / array[string] | true / `auto` / `[]` | No | Controls frontend CSRF validation, the token cookie Secure attribute, and explicitly exempt frontend paths; `/api/**` is outside CSRF scope. |
| `web.base_url` | string | empty | No | Public origin used when constructing absolute account verification and password-reset links. |
| `web.cors` | string | `*` | No | CORS origin policy; deployment and trusted-proxy rules determine effective origins. |
| `web.hsts.enabled` / `.max_age_seconds` / `.include_subdomains` / `.preload` | boolean / integer / boolean / boolean | true / `63072000` / true / true | No | Emits HSTS only on HTTPS responses; a zero max age disables it, and preload requires the operator to keep every subdomain on HTTPS. |
| `web.announcements.enabled` / `.messages` | boolean / array[object] | true / `[]` | No | Site-wide timed notices; see the announcement behavior described above. |
| `web.announcements.messages[].id` | string | required | No | Unique lowercase announcement identifier. |
| `web.announcements.messages[].type` | string | empty | No | Notice style: `info`, `warning`, `error`, or `success`. |
| `web.announcements.messages[].title` / `.message` | string | empty | No | Notice heading and plain-text message. |
| `web.announcements.messages[].start` / `.end` | RFC 3339 UTC timestamp | empty | No | Optional visibility window; empty start means immediately and empty end means no expiry. |
| `web.announcements.messages[].dismissible` | boolean | `false` | No | Allows a visitor to dismiss the notice. |
| `web.robots.allow` / `.deny` | array[string] | `[/, /api]` / `[/server/administration]` | No | Paths written to the generated robots policy. |
| `web.reports.rate_limit_per_minute` / `.rate_limit_per_ip_burst` | integer | `60` / `10` | No | Content Security Policy report ingestion limits. |
| `web.csp.reports_enabled` / `.reports_sample_rate` | boolean / number | true / `1` | No | Controls CSP report collection and sampling. |
| `web.csp.mode` | string | automatic | No | Chooses enforcing CSP or report-only mode; development uses report-only unless `enforce` is explicitly selected. |
| `output.color` / `.emoji` | boolean or unset | unset | No | Per-process console output preferences; environment and terminal capability may affect the effective value. |
| `mongodb.url` / `.database` / `.replica_set` / `.max_pool_size` / `.min_pool_size` | varies by setting | empty / empty / empty / 0 / 0 | Yes | Optional document database connection settings; `mongodb.url` credentials must use the secret configuration path. |
| `web.security.policy` | string | empty | No | Operator disclosure policy in Markdown. Blank uses the built-in policy; non-empty values are limited to 65,536 UTF-8 bytes and sanitized before rendering. |
| `web.security.report_url` | URL | `https://github.com/webappsgo/usenexus/security/advisories/new` | No | Repository vulnerability-reporting URL published first in the security.txt Contact entries. |
| `web.security.expires` | RFC 3339 timestamp | one year from the current date | No | Expiration timestamp published in security.txt; the value is automatically renewed. |
| `web.security.keyservers` | array[string] | `[]` | No | Keyserver hostnames to which the generated public security key is published. |
| `web.headers.nel.enabled` / `.max_age_seconds` / `.include_subdomains` / `.sample_rate` | boolean / integer / boolean / number | true / `2592000` / true / `1.0` | No | Controls the NEL response header and the fraction of failed requests browsers report; sample rate is from 0.0 to 1.0. |
| `web.headers.clear_site_data.on_logout` / `.on_account_delete` / `.on_consent_withdrawal` / `.execution_contexts` | boolean | true / true / true / false | No | Controls Clear-Site-Data behavior for each lifecycle event; execution-context clearing is opt-in. |
| `web.headers.coop` / `.coep` / `.corp` | string | `unsafe-none` / `unsafe-none` / `cross-origin` | No | Cross-origin isolation response policies. |
| `web.headers.origin_agent_cluster` / `.cross_domain_policies` | boolean / string | true / `none` | No | Emits Origin-Agent-Cluster and the legacy cross-domain policy header. |
| `web.headers.dns_prefetch_control` | string | empty | No | Empty omits the header; `on` or `off` explicitly controls browser DNS prefetching. |
| `cli.binary_download.dir` | path | `{data_dir}/cli` | No | Directory containing operator-provisioned CLI release binaries and their version and checksum files. |
| `cli.binary_download.require_auth` | boolean | `false` | No | Requires a bearer token to download CLI binaries. |

#### External identity providers

OIDC, LDAP, and SAML provider definitions live under `server.auth`. Each
authentication family is disabled until its family-level `enabled` switch is
set to `true`; provider entries are matched and merged by their `name`. A
provider is usable only when both switches are enabled. The private OIDC
client secret and LDAP bind password belong in `secrets.yml`. An automatically
generated SAML SP private key is also stored there, encrypted at rest. Changes
to these settings are reloaded without a server restart.

| Setting | Type | Default | Restart needed? | Meaning |
|---|---|---|---|---|
| `server.auth.oidc.enabled` | boolean | `false` | No | Enables the OIDC provider family. |
| `server.auth.oidc.providers` | array[object] | `[]` | No | Named OIDC providers; entries merge by `name`. |
| `server.auth.oidc.providers[].name` | string | required | No | Stable provider key used by login routes and secret merging. |
| `server.auth.oidc.providers[].display_name` | string | provider name | No | Label shown on the sign-in button. |
| `server.auth.oidc.providers[].enabled` | boolean | `true` | No | Enables this provider when the family is enabled. |
| `server.auth.oidc.providers[].issuer` | HTTPS URL | required | No | OpenID Connect issuer used for discovery and token validation. |
| `server.auth.oidc.providers[].client_id` | string | required | No | Client identifier registered with the identity provider. |
| `server.auth.oidc.providers[].client_secret` | secret string | required | No | Client credential stored in `secrets.yml`. |
| `server.auth.oidc.providers[].scopes` | array[string] | `[openid, profile, email, groups]` | No | Claims requested during authorization. |
| `server.auth.oidc.providers[].auto_register` | boolean | `false` | No | Allows account creation when regular users are enabled. |
| `server.auth.oidc.providers[].claims_mapping` | map[string]string | username, email, name, groups | No | Maps local identity fields to OIDC claim names. |
| `server.auth.oidc.providers[].username_resolution.mode` | enum | `prompt_on_first_login` | No | Resolves a username conflict by prompting or rejecting. |
| `server.auth.oidc.providers[].username_resolution.allow_custom_on_first_login` | boolean | `true` | No | Allows a new external user to choose an available name. |
| `server.auth.oidc.providers[].admin_groups` | array[string] | common admin group names | No | Groups allowed to sign in as server administrators. |
| `server.auth.oidc.providers[].role_mapping` | map[string]array[string] | common admin, moderator, and user groups | No | Maps external groups to regular-user roles. |
| `server.auth.oidc.providers[].pkce` | boolean | `true` | No | Requires PKCE with S256 for the authorization-code flow. |
| `server.auth.oidc.providers[].use_state` | boolean | `true` | No | Requires and validates the per-request CSRF state value. |
| `server.auth.oidc.providers[].use_nonce` | boolean | `true` | No | Requires and validates the ID-token nonce. |
| `server.auth.oidc.providers[].discovery_cache_ttl` | duration | `1h` | No | Lifetime of the cached discovery document. |
| `server.auth.oidc.providers[].clock_skew` | duration | `2m` | No | Allowed clock difference when validating ID-token times. |
| `server.auth.oidc.providers[].token_refresh_interval` | duration | `15m` | No | Refresh cadence; `0` disables token refresh. |
| `server.auth.oidc.providers[].rp_initiated_logout` | boolean | `true` | No | Ends the identity-provider session when discovery advertises an end-session endpoint. |
| `server.auth.oidc.providers[].backchannel_logout` | boolean | `false` | No | Enables the OIDC back-channel logout receiver. |
| `server.auth.oidc.providers[].revoke_sessions_on_delete` | boolean | `true` | No | Revokes provider sessions when the provider is removed. |
| `server.auth.ldap.enabled` | boolean | `false` | No | Enables the LDAP provider family. |
| `server.auth.ldap.providers` | array[object] | `[]` | No | Named LDAP providers; entries merge by `name`. |
| `server.auth.ldap.providers[].name` | string | required | No | Stable provider key used by login routes and secret merging. |
| `server.auth.ldap.providers[].display_name` | string | provider name | No | Label shown on the sign-in button. |
| `server.auth.ldap.providers[].enabled` | boolean | `true` | No | Enables this provider when the family is enabled. |
| `server.auth.ldap.providers[].server` | LDAP URL | required | No | Directory URL; its `ldap` or `ldaps` scheme must match `tls_mode`. |
| `server.auth.ldap.providers[].bind_dn` | distinguished name | required | No | Service account used for directory searches. |
| `server.auth.ldap.providers[].bind_password` | secret string | required | No | Service-account password stored in `secrets.yml`. |
| `server.auth.ldap.providers[].base_dn` | distinguished name | required | No | Search base for user and group entries. |
| `server.auth.ldap.providers[].user_filter` | LDAP filter | `(uid={username})` | No | Search filter; it must include `{username}`. |
| `server.auth.ldap.providers[].auto_register` | boolean | `false` | No | Allows account creation when regular users are enabled. |
| `server.auth.ldap.providers[].attributes` | map[string]string | username, email, name, groups, unique_id | No | Maps LDAP attributes to local identity fields. |
| `server.auth.ldap.providers[].username_resolution.mode` | enum | `prompt_on_first_login` | No | Resolves a username conflict by prompting or rejecting. |
| `server.auth.ldap.providers[].username_resolution.allow_custom_on_first_login` | boolean | `true` | No | Allows a new external user to choose an available name. |
| `server.auth.ldap.providers[].admin_groups` | array[string] | common administrator group DNs | No | Groups allowed to sign in as server administrators. |
| `server.auth.ldap.providers[].role_mapping` | map[string]array[string] | common admin, moderator, and user group DNs | No | Maps external groups to regular-user roles. |
| `server.auth.ldap.providers[].tls_mode` | enum | `starttls` | No | Transport mode: `ldaps`, `starttls`, or loopback-only `none`. |
| `server.auth.ldap.providers[].tls_verify` | boolean | `true` | No | Verifies the directory server certificate; remote verification cannot be disabled. |
| `server.auth.ldap.providers[].connect_timeout` | duration | `5s` | No | Connection timeout. |
| `server.auth.ldap.providers[].request_timeout` | duration | `10s` | No | Bind and search request timeout. |
| `server.auth.ldap.providers[].pool.max_conns` | integer | `10` | No | Maximum service-account connections in the pool. |
| `server.auth.ldap.providers[].pool.max_idle` | integer | `5` | No | Maximum idle service-account connections. |
| `server.auth.ldap.providers[].pool.reconnect` | boolean | `true` | No | Retries against the next configured server after connection failure. |
| `server.auth.ldap.providers[].failover_servers` | array[string] | `[]` | No | Additional directory URLs tried in order. |
| `server.auth.ldap.providers[].follow_referrals` | boolean | `false` | No | Follows LDAP referrals returned by the directory. |
| `server.auth.ldap.providers[].page_size` | integer | `500` | No | Maximum results per RFC 2696 paged-search request. |
| `server.auth.ldap.providers[].nested_groups` | boolean | `false` | No | Resolves nested directory-group membership. |
| `server.auth.ldap.providers[].bind_failure_backoff` | duration | `30s` | No | Backoff after repeated service-account bind failures. |
| `server.auth.saml.enabled` | boolean | `false` | No | Enables the SAML provider family. |
| `server.auth.saml.providers` | array[object] | `[]` | No | Named SAML providers; entries merge by `name`. |
| `server.auth.saml.providers[].name` | string | required | No | Stable provider key used by routes and secret merging. |
| `server.auth.saml.providers[].display_name` | string | provider name | No | Label shown on the sign-in button. |
| `server.auth.saml.providers[].enabled` | boolean | `true` | No | Enables this provider when the family is enabled. |
| `server.auth.saml.providers[].idp_metadata_url` | HTTPS URL | required unless XML is supplied | No | IdP metadata document fetched over HTTPS. |
| `server.auth.saml.providers[].idp_metadata_xml` | XML string | empty | No | Inline IdP metadata; use instead of a metadata URL. |
| `server.auth.saml.providers[].sp_entity_id` | URL | FQDN-derived | No | Service-provider entity ID advertised to the IdP. |
| `server.auth.saml.providers[].acs_url` | URL | FQDN-derived | No | Assertion Consumer Service endpoint receiving IdP responses. |
| `server.auth.saml.providers[].sign_requests` | boolean | `true` | No | Signs AuthnRequest and LogoutRequest messages with the SP key. |
| `server.auth.saml.providers[].clock_skew` | duration | `2m` | No | Allowed clock difference when validating assertion times. |
| `server.auth.saml.providers[].auto_register` | boolean | `false` | No | Allows account creation when regular users are enabled. |
| `server.auth.saml.providers[].attribute_mapping` | map[string]string | username, email, name, groups | No | Maps assertion attributes to local identity fields. |
| `server.auth.saml.providers[].username_resolution.mode` | enum | `prompt_on_first_login` | No | Resolves a username conflict by prompting or rejecting. |
| `server.auth.saml.providers[].username_resolution.allow_custom_on_first_login` | boolean | `true` | No | Allows a new external user to choose an available name. |
| `server.auth.saml.providers[].admin_groups` | array[string] | common admin group names | No | Groups allowed to sign in as server administrators. |
| `server.auth.saml.providers[].role_mapping` | map[string]array[string] | common admin, moderator, and user groups | No | Maps external groups to regular-user roles. |
| `server.auth.saml.providers[].nameid_format` | URI | persistent NameID | No | NameID format requested from the IdP. |
| `server.auth.saml.providers[].auto_generate_cert` | boolean | `true` | No | Generates and rotates the SP keypair; the private key is stored encrypted in `secrets.yml`. |
| `server.auth.saml.providers[].sp_cert_path` | path | empty | No | Operator-managed SP certificate path when automatic generation is disabled. |
| `server.auth.saml.providers[].sp_key_path` | path | empty | No | Operator-managed SP private-key path when automatic generation is disabled. |
| `server.auth.saml.providers[].sp_private_key_pem` | secret string | generated when enabled | No | Encrypted private key for an automatically generated SP keypair, stored in `secrets.yml`. |
| `server.auth.saml.providers[].sp_certificate_pem` | PEM string | generated when enabled | No | Public certificate paired with the generated SP key. |
| `server.auth.saml.providers[].cert_expiry_days` | integer | `3650` | No | Validity period for generated SP certificates. |
| `server.auth.saml.providers[].slo_enabled` | boolean | `true` | No | Enables SP-initiated and IdP-initiated single logout. |
| `server.auth.saml.providers[].idp_slo_url` | URL | empty | No | IdP single-logout endpoint. |
| `server.auth.saml.providers[].allow_idp_initiated` | boolean | `false` | No | Allows unsolicited IdP-initiated login responses. |

#### Tor and I2P

Tor and I2P settings are read from `server.tor` and `server.i2p`. Changes are
applied through the overlay manager without restarting the usenexus server;
the manager may restart the Tor process or replace the I2P session.

| Setting | Type | Default | Restart needed? | Meaning |
|---|---|---|---|---|
| `server.tor.binary` | path | automatic detection | No | Tor executable; an empty value searches the supported executable locations. |
| `server.tor.expose` | boolean | `false` | No | Allows the configured onion address to be advertised where the request behavior permits it. |
| `server.tor.contact_email` | email address | empty | No | Contact shown on Tor responses; no clearnet contact is substituted when empty. |
| `server.tor.use_network` | boolean | `false` | No | Enables Tor network access for the managed daemon. |
| `server.tor.allow_user_preference` | boolean | `true` | No | Allows the Tor user preference configured for the managed daemon. |
| `server.tor.max_circuits` | integer | `32` | No | Maximum pending client circuits; valid range is 1–128. |
| `server.tor.startup_timeout` | integer seconds | `60` | No | Maximum time to wait for the managed Tor process to start. |
| `server.tor.circuit_timeout` | integer seconds | `60` | No | Tor circuit build timeout; valid range is 10–300 seconds. |
| `server.tor.bootstrap_timeout` | integer seconds | `180` | No | Maximum time to wait for Tor bootstrap; valid range is 30–600 seconds. |
| `server.tor.safe_logging` | boolean | `true` | No | Enables the managed daemon's safe logging policy. |
| `server.tor.max_streams_per_circuit` | integer | `100` | No | Stream limit for each Tor circuit; valid range is 10–500. |
| `server.tor.close_circuit_on_stream_limit` | boolean | `true` | No | Closes a circuit after its stream limit is reached. |
| `server.tor.bandwidth_rate` | size per second | `1 MB` | No | Managed Tor bandwidth rate. |
| `server.tor.bandwidth_burst` | size per second | `2 MB` | No | Managed Tor burst rate; must be at least the configured bandwidth rate. |
| `server.tor.max_monthly_bandwidth` | size or `unlimited` | `100 GB` | No | Monthly Tor traffic accounting limit. |
| `server.tor.num_intro_points` | integer | `3` | No | Hidden-service introduction points; valid range is 3–10. |
| `server.tor.virtual_port` | integer | `80` | No | Virtual port advertised by the hidden service; valid range is 1–65535. |
| `server.i2p.enabled` | boolean | `true` in an application container; otherwise `false` | No | Activates the I2P eepsite when its provider is available. |
| `server.i2p.expose` | boolean | `false` | No | Allows the configured I2P address to be advertised where request behavior permits it. |
| `server.i2p.binary` | path | automatic detection | No | `i2pd` executable; an empty value searches the supported executable locations. |
| `server.i2p.sam_address` | host:port | `127.0.0.1:7656` | No | Address of the I2P SAM bridge. |
| `server.i2p.virtual_port` | integer | `80` | No | Virtual port advertised by the I2P eepsite; valid range is 1–65535. |
| `server.i2p.inbound_length` | integer | `3` | No | Number of inbound tunnel hops; valid range is 0–7. |
| `server.i2p.outbound_length` | integer | `3` | No | Number of outbound tunnel hops; valid range is 0–7. |
| `server.i2p.inbound_quantity` | integer | `5` | No | Number of inbound tunnels; valid range is 1–16. |
| `server.i2p.outbound_quantity` | integer | `5` | No | Number of outbound tunnels; valid range is 1–16. |
| `server.i2p.signature_type` | integer | `7` | No | Destination signature type: `0` (DSA-SHA1) or `7` (EdDSA-Ed25519). |
| `server.i2p.bootstrap_timeout` | integer seconds | `300` | No | Maximum time to wait for I2P bootstrap; valid range is 30–600 seconds. |

For NNTPS, `server.ssl.enabled` must be `true` and `nntp.tls_port` must be
greater than zero. STARTTLS on the plain NNTP listener also requires
`server.ssl.enabled` and an available valid certificate. If `server.ssl.cert`
and `server.ssl.key` are empty, the
server searches for a certificate and key in this order:

1. `/etc/letsencrypt/live/{server.fqdn}/`
3. `{config_dir}/ssl/letsencrypt/{server.fqdn}/`
4. `{config_dir}/ssl/local/{server.fqdn}/`

NNTPS verifies the certificate validity dates and, when configured, its
hostname. Certificates are reloaded for new TLS handshakes. In dual-port mode,
the HTTP listener permanently redirects requests to the HTTPS port with status
308, except for ACME HTTP-01 challenges, loopback health requests, and Tor or
I2P requests. A single-port deployment serves plain HTTP.

The complete every-start and init-only variable lists are above. SQLite data
defaults under `{data_dir}/db`; `DATABASE_DIR` selects another location.

Rate limits are always on. Windows use seconds and counters are persisted in
the active database. Exceeded requests receive HTTP 429, a `Retry-After`
header, and the canonical JSON error response.

## Restore Limits

Restore limits are configured under `server.restore` in the merged
configuration and apply to the complete expanded result when a full archive
and incremental archive are combined.
The server checks them before applying any restored file:

| Key | Type | Default | Restart needed? | Meaning |
| --- | --- | --- | --- | --- |
| `server.restore.max_archive_size` | string | `20GB` | No | Maximum size of one archive file. |
| `server.restore.max_expanded_size` | string | `50GB` | No | Maximum combined expanded size. |
| `server.restore.max_files` | integer | `1000000` | No | Maximum number of archive entries. |
| `server.restore.max_path_length` | integer | `4096` | No | Maximum archive path length in bytes. |

Byte sizes accept a bare byte count or a `KB`, `MB`, `GB`, or `TB` suffix.
Zero, negative, or malformed values fall back to their defaults with a warning.

## Legacy Import Limits

Legacy NNTP and Mailman imports read operator-provided files from
`{data_dir}/imports`. These limits are configured under `server.import` in the
merged configuration; file count, each regular file's size, and total
source bytes are checked before parsing:

| Key | Type | Default | Restart needed? | Meaning |
| --- | --- | --- | --- | --- |
| `server.import.max_archive_size` | string | `1GB` | No | Reserved for archive-based import formats. |
| `server.import.max_expanded_size` | string | `4GB` | No | Maximum combined size of source files. |
| `server.import.max_files` | integer | `10000` | No | Maximum number of regular source files. |
| `server.import.max_file_size` | string | `512MB` | No | Maximum size of one source file. |
| `server.import.max_ratio` | integer | `100` | No | Reserved for archive-based import formats. |

The current legacy import formats do not accept uploaded archives, so the
archive size and compression ratio settings do not apply to these imports.

## Log Files

`server.logs.level` sets the application level; empty follows the run mode
(production uses `info`, development and debug use `debug`). Log filenames are
fixed by kind (`access.log`, `server.log`, `error.log`, the configured audit
filename (default `audit.log`), `security.log`, and `debug.log`). Shared rotation and retention defaults are
`weekly,50MB` and `none`; a kind can override either value. Access formats are
`apache`, `nginx`, `json`, or `custom`; custom format variables are validated
against the AI.md catalog. Server and error logs use `text` or `json`, audit is
JSON only, security supports `fail2ban`, `syslog`, `cef`, `json`, or `text`, and
debug supports `text` or `json` and is disabled by default.

The server writes configured local files as ASCII with mode `0600`. The audit
file is JSON Lines and tamper-evident. In system mode, an existing group set in
`server.logs.audit.group` gives the log directory mode `2750` and the audit file
mode `0640`; the server never creates that group. Without a valid group, the
directory is `0755` and the audit file is `0600`. User mode ignores a nonempty
group setting with a warning and uses `0700`/`0600`. Access
records go to `access.log`; failures also go to `error.log`; application events
go to `server.log`; security events go to `security.log`; and debug records go
to `debug.log` only when that file is enabled. Successful health checks are
suppressed from access and console request logs. The configured audit file
remains the authoritative audit record.

## Remote Log Delivery

Remote Loki and syslog delivery are disabled by default. The runtime currently
forwards application `slog` records, HTTP access records, and audit-writer
entries through bounded asynchronous queues; security audit entries receive the
`security` category. Successful health checks are suppressed from request
logging, and credential-bearing URL path segments and referer query strings are
redacted before remote delivery.
Loki URLs must end in
`/loki/api/v1/push`; credentials belong in `secrets.yml` under
`server.logs.remote.loki.auth`, never in the URL or `server.yml`. Loki labels
are limited to the static `service`, `environment`, and `level` keys.

```yaml
server:
  logs:
    remote:
      loki:
        enabled: true
        push_url: https://logs.example.net/loki/api/v1/push
        tenant_id: example
        auth:
          type: bearer
        labels: {service: usenexus, environment: production}
        batch_size: 1000
        flush_interval: 1s
        queue_capacity: 10000
      syslog:
        enabled: true
        address: logs.example.net
        transport: tls
        app_name: usenexus
        facility: user
        tls:
          verify_peer: true
          ca_file: collector-ca.pem
```

Keep the bearer credential in `{config_dir}/secrets.yml`:

```yaml
server:
  logs:
    remote:
      loki:
        auth:
          bearer_token: replace-with-the-issued-token
```

Syslog accepts `udp`, `tcp`, or `tls`; TLS files are relative to
`{config_dir}/ssl/`, and an mTLS client private key must have mode `0600`.
Backups include configured syslog CA, client certificate, and client key files
even without `--include-ssl`; restore writes each file with mode `0600`.
Remote delivery does not block application logging; queue overflow drops the
newest event. Transient delivery failures retry with bounded backoff. Plain
UDP/TCP have no confidentiality or peer authentication; TLS verifies peers by
default. Debug records are forwarded only when the operator explicitly enables
`--debug`.

The authenticated `GET /server/metrics/loki` endpoint returns only whether the
sink is enabled, its state, queue depth, last success time, and a stable failure
code. It does not return log lines, target URLs, tenant IDs, credentials, or raw
errors.
