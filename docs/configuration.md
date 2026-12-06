# Configuration

## Files

By default, the configuration directory is `%APPDATA%\webappsgo\usenexus` on
Windows, `~/Library/Application Support/webappsgo/usenexus` on macOS,
`~/.config/webappsgo/usenexus` for a non-root Unix user, and
`/etc/webappsgo/usenexus` for a system installation. The container image uses
`/config/usenexus`. `--config` or `CONFIG_DIR` selects another directory.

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
| `DOMAIN` | Hostname override; a comma-separated list sets the primary and additional names. |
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
place with a byte-for-byte `.bak` copy beside the changed file. See the
upgrade notes in the relevant key reference entries before removing backups.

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
  https_port: 443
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

| Field | Default | Notes |
|---|---|---|
| `server.address` | `[::]` | HTTP bind address; the every-start `LISTEN` variable or `--address` flag overrides it. |
| `server.port` | `80` | HTTP port; `PORT` or `--port` overrides it. |
| `server.https_port` | `443` | Direct HTTPS listener for automatic TLS certificates. Set to `0` when a trusted front-end terminates HTTPS. |
| `server.trusted_proxies.additional` | `[]` | Up to 256 additional proxy IPs, CIDRs, or DNS names allowed to supply forwarding headers. Private and loopback peers are trusted by default. DNS names are refreshed every five minutes. |
| `server.trusted_proxies.client_ip_header` | `auto` | Selects `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, or `X-Client-IP`; pin to the header your front proxy overwrites or appends. |
| `server.security.allowlist` | `[]` | Trusted IP addresses or CIDRs that bypass IP enforcement and rate limits, but never authentication, authorization, or CSRF checks. |
| `server.healthz.root.enabled` | `false` | Mounts `/healthz` as an exact content-negotiated alias of `/server/healthz`. |
| `server.geoip.enabled` | `true` | Enables country lookups and country blocking. Missing databases and lookup errors fail open. |
| `server.geoip.deny_countries` | `[]` | Uppercase ISO 3166-1 alpha-2 country codes to block. |
| `server.geoip.allow_countries` | `[]` | If set, only these countries pass; this takes precedence over the deny list. |
| `server.geoip.presets` | `{}` | Operator-authored country code lists; presets never apply until selected and reviewed. |
| `server.rate_limit.read` | `120` requests / `60` seconds | Per-client read requests; valid authenticated tokens or sessions get an independent identity. |
| `server.rate_limit.write` | `10` requests / `60` seconds | Per-client write requests. |
| `server.rate_limit.health` | `120` requests / `60` seconds | Per-client health and status requests. |
| `server.rate_limit.global_burst` | `240` | Per-client ceiling across endpoint classes. |
| `server.rate_limit.strict` | `10` requests / `900` seconds | Strict token and restore operations. |
| `server.rate_limit.auth.*` | login `5/900`, reset `3/3600`, registration `5/3600`, upload `10/3600` | Additional limits for sensitive authentication and upload routes. |
| `server.seo.feed.max_items` | `50` | Entries in public Atom/RSS feeds; range 1–200. |
| `server.seo.feed.title` | empty | Channel title, defaulting to `usenexus`. |
| `server.admin_path` | `administration` | Lowercase path segment of 2–32 letters, digits, or hyphens; reserved or conflicting values fall back to `administration` with a warning. |
| `server.session.admin.cookie_name` / `.user.cookie_name` | `admin_session` / `user_session` | Names of the administrator and regular-user session cookies. |
| `server.session.admin.max_age` / `.user.max_age` | `30d` / `7d` | Absolute session lifetime; accepts Go duration units and day notation. |
| `server.session.admin.idle_timeout` / `.user.idle_timeout` | `24h` / `24h` | Session expires after this period without activity. |
| `server.session.extend_on_activity` | `true` | Refreshes the inactivity timer after authenticated requests, without extending absolute expiry. |
| `server.session.secure` | `auto` | Cookie Secure policy: `auto`, `true`, or `false`. |
| `server.session.http_only` | `true` | Prevents browser scripts from reading session cookies. |
| `server.session.same_site` | `strict` | Cookie policy: `strict`, `lax`, or `none`; `none` requires `server.session.secure: true`. |
| `server.api_version` | `v1` | Version segment used by HTTP API routes. |
| `server.metrics.enabled` | `true` | Enables internal Prometheus, Grafana, and Loki endpoints. |
| `server.metrics.root.enabled` | `true` | Enables `/metrics[/{service}]` aliases; `/server/metrics` stays available when disabled. |
| `server.metrics.auth.tokens.*` | generated | Per-service bearer credentials stored in `secrets.yml`; never put live tokens in `server.yml`. |
| `server.metrics.auth.allow_unauthenticated` | `false` | Skips metrics token checks; only use behind a trusted firewall. |
| `server.metrics.include_system` / `.include_runtime` | `true` | Controls host CPU, memory, data-directory disk, process, and Go runtime metric families. |
| `server.metrics.loki.max_entries` / `.max_age` | `1000` / `1h` | Bounds the in-memory sanitized log buffer. The separate optional outbound Loki sink is configured under `server.logs.remote.loki`; status endpoints never return log content or sink details. |
| `server.metrics.duration_buckets` / `.size_buckets` | standard buckets | Histogram buckets for HTTP request duration and size metrics. |
| `server.mode` | `production` | Effective mode priority is `--mode`, `MODE`, `server.mode`, then `production`. `dev`/`devel` normalize to `development`; `prod` normalizes to `production`. |
| `server.fqdn` | empty | NNTP greeting hostname and certificate hostname check; required for automatic certificate discovery. |
| `server.public_origin` | empty | Trusted absolute HTTPS origin for account activation links. When empty, user activation links use the first valid hostname in `DOMAIN`. |
| `server.ssl.enabled` | `false` | Enables NNTPS and STARTTLS on NNTP and inbound SMTP when a valid certificate is available; direct HTTPS uses the separate `server.https_port` listener. |
| `server.ssl.cert` / `server.ssl.key` | empty | Optional certificate and key paths; relative paths resolve under the config directory's `ssl/` folder. Configure both or neither. |
| `server.ssl.min_version` | `TLS1.2` | Minimum TLS version for NNTPS (`TLS1.2` or `TLS1.3`). |
| `server.ssl.letsencrypt.enabled` / `.email` / `.challenge` / `.staging` | `false` / empty / `http-01` / `false` | Enables automatic certificate management, its contact address, challenge type, and staging directory. |
| `server.ssl.letsencrypt.domains` | `[]` | Up to 100 unique certificate host names. Empty uses the resolved server FQDN followed by valid `DOMAIN` values. A configured list is applied at the next issuance or renewal. |
| `server.ssl.letsencrypt.dns_provider` | empty | Lego DNS provider used only with `dns-01`; DNS credentials are stored in `secrets.yml` and edited through the separate credential endpoint. |
| `server.privacy.data.sold` | `false` | Selects the privacy page's data-use language. |
| `server.privacy.data.stored_on_server` | `true` | States whether data is stored on this server. |
| `server.privacy.data.sharing` | email relay entry | Deployment-configured sharing disclosures shown on `/server/privacy`. |
| `server.privacy.retention.period` | account retention text | Retention statement shown on `/server/privacy`. |
| `server.privacy.retention.export_available` / `.deletion_available` | `true` | States whether account export and deletion are available. |
| `server.privacy.cookies.*` | category settings | Cookie category availability and descriptions shown on `/server/privacy`. |
| `server.privacy.third_party.services` | empty | Additional services, purposes, data sent, and policy URLs shown on `/server/privacy`. |
| `server.branding.content.about`, `.privacy`, `.terms` | empty | Optional entries in the merged configuration; each has a `format` (`md`, `html`, or `txt`) and a `body` string or language map. About and privacy extend built-in content; terms replaces it. Bodies resolve the request language, then `default`, and are sanitized before rendering. |
| `server.branding.content.header`, `.footer` | empty | Optional HTML entries in the merged configuration with `format: html` and a string or language-map `body`; header extends the public header and footer controls the optional custom footer block. |
| `web.ui.theme` / `web.ui.accent` | `dark` / empty | Merged configuration settings. Theme is `dark`, `light`, or `auto`. Accent accepts `#RRGGBB`; usenexus derives separate WCAG 4.5:1 primary colors for dark and light backgrounds and generates their tinted backgrounds in `/static/css/runtime.css`. Invalid accent values are ignored with a warning and use the built-in palette. |
| `nntp.address` | `0.0.0.0` | Plain NNTP bind address. |
| `nntp.port` | `119` | Set to `0` to disable plain NNTP. |
| `nntp.tls_port` | `563` | Requires `server.ssl.enabled: true` and a valid certificate. |
| `nntp.mode` | `both` | `feeder` keeps the NNTP listener available for authenticated peer feeds and rejects direct reader commands. |
| `nntp.peer_max_age` | `720h` | Peer articles older than this duration are rejected. |
| `nntp.peer_articles_per_minute` | `60` | Per authenticated peer connection; exceeding the limit starts a one-minute temporary hold. |
| `nntp.peer_bytes_per_minute` | `10485760` | Maximum accepted article bytes per authenticated peer connection per minute; exceeding it starts a one-minute temporary hold. |
| `nntp.max_connections` | `256` | Enforced server-wide connection cap. |
| `nntp.max_connections_per_ip` | `10` | Per-source connection limit. |
| `nntp.auth_required_for_post` | `true` | Unauthenticated POST is refused. AUTHINFO USER/PASS works on encrypted NNTP sessions (STARTTLS or NNTPS) and checks verified, unsuspended regular-user records. Create accounts through the web registration and invitation flows. |
| `nntp.auth_required_for_read` | `false` | When enabled, NNTP content commands require authentication. Authenticate after STARTTLS or over NNTPS; plaintext NNTP cannot authenticate. |
| `smtp_in.address` | `0.0.0.0` | Inbound SMTP bind address. |
| `smtp_in.port` | `25` | Bind failure falls back to port 2525 and then an OS-assigned port. Set to `0` to disable. |
| `smtp_in.require_starttls` | `false` | Refuses mail transactions until STARTTLS has completed; requires `server.ssl.enabled: true`. |
| `smtp_in.auth_enabled` | `false` | Enables SMTP AUTH PLAIN for verified regular users, only after TLS. Requires `server.ssl.enabled: true`. |
| `smtp_in.require_auth` | `false` | Requires successful SMTP AUTH before accepting MAIL FROM; requires `auth_enabled`. |
| `smtp_in.max_message_size` | `10485760` | Maximum complete inbound message size in bytes (10 MiB). |
| `smtp_in.max_recipients` | `50` | Maximum accepted list recipients per SMTP transaction. |
| `smtp_in.max_connections` | `256` | Maximum concurrent inbound SMTP connections. |
| `server.notifications.email.smtp.host` | empty | Outbound relay hostname. Empty triggers first-run detection across loopback, Docker gateway, default gateway, FQDN, global IPv4, `mail.{fqdn}`, and `smtp.{fqdn}` candidates. |
| `server.notifications.webui.position` | `top-right` | Toast position: `top-right`, `top-left`, `bottom-right`, or `bottom-left`. |
| `server.notifications.webui.duration` / `.warning_duration` | `3` / `5` seconds | Success/info and warning toast dismissal; `0` keeps the toast until dismissed. Error toasts remain manual. |
| `server.notifications.database_error.enabled` / `.failures` / `.repeat` | `true` / `3` / `24h` | Consecutive failed database probes and repeat interval for alerting. |
| `server.notifications.disk_low.enabled` / `.threshold_percent` / `.repeat` | `true` / `85` / `24h` | Used-space alert policy for the volumes holding data, logs, and backups. |
| `server.notifications.ssl_expiring` / `.ssl_expiring_days` | `true` / `7` | Certificate expiry email policy and reminder threshold (`1`, `3`, or `7` days). |
| `server.notifications.backup_success` / `.backup_failure` / `.security_alerts` / `.update_available` | `false` / `true` / `true` / `false` | Server-wide event email defaults; personal administrator preferences may further restrict delivery. |
| `server.notifications.retention_days` | `30` | Keeps WebUI notification records for 1–3650 days; the daily security cleanup removes expired records. |
| `server.notifications.email.smtp.port` | `587` | Outbound relay port. Detection checks 25, 465, then 587. Port 465 selects implicit TLS in `auto` mode. Invalid numeric/range values fall back to 587 with a warning. |
| `server.notifications.email.smtp.username` / `.password` | empty | Optional relay credentials; the SMTP password is stored in `secrets.yml`, and authentication is sent only after TLS is established. |
| `server.notifications.email.smtp.tls` | `auto` | `auto`, `starttls`, `tls`, or `none`; auto uses implicit TLS on 465 and STARTTLS when offered on other ports. Unknown values fall back to `auto` with a warning. |
| `server.notifications.email.from.name` / `.email` | app name / `no-reply@{fqdn}` | Outbound From display name and mailbox. Email enables only after a successful startup handshake. |
| `server.scheduler.timezone` | `America/New_York` | IANA time zone used for cron schedules. The scheduler embeds zone data for minimal containers. |
| `server.scheduler.catch_up_window` | `1h` | Runs a missed task at startup when it is no more than this old. Must be a positive duration. |
| `server.scheduler.tasks.{task}.schedule` | per-task schedule | Five-field cron (Sunday is `0` or `7`), `@hourly`, `@daily`, `@weekly`, `@monthly`, or `@every` seconds, minutes, or hours. |
| `server.scheduler.tasks.{task}.enabled` | per-task setting | Enables or disables a configurable task. Critical maintenance tasks cannot be disabled. |
| `server.scheduler.tasks.{task}.retry_on_fail` / `.retry_delay` | false / task-specific | Enables bounded retries for supported tasks; retry delay is a positive duration. |
| `server.features.custom_domains.*` | see defaults above | Controls owner limits, supported hostname types, verification TTL, SSL requirement, certificate renewal window, and reserved/blocked domains. See [custom domains](custom-domains.md). |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | unset | Init-only first-run values for `server.notifications.email`; later environment changes do not override saved settings. `SMTP_PASSWORD` is stored in `secrets.yml`. |
| `server.users.enabled` | `true` | Enables subscriber accounts and `/users/*` self-service routes. |
| `server.users.registration.mode` | `open` | `open` allows self-registration; `private` hides public registration while retaining admin-issued invites. |
| `server.users.registration.require_email_verification` | `true` | Requires one-time email verification when outbound SMTP is configured and passes its startup handshake. Without working SMTP, email is disabled and registration skips verification. |
| `server.users.registration.allowed_domains` | `[]` | Optional exact or parent domains allowed during public registration and admin invitations. |
| `server.users.registration.blocked_domains` | `[]` | Domains rejected during public registration and admin invitations. |
| `server.users.registration.invite_expiration_days` | `7` | Lifetime of admin-issued user invitations. |
| `server.users.roles.available` | `[admin, moderator, user]` | Built-in regular-user roles plus any configured custom role slugs. All three built-ins are required. |
| `server.users.roles.default` | `user` | Role assigned to new regular-user accounts; it must appear in `available`. |
| `server.users.roles.permissions` | `{}` | Permission arrays for custom roles only; accepted permissions are `read`, `write`, `delete`, and `moderate`. |
| `auth.password_reset_ttl` | `1h` | Lifetime of one-time password reset links. |
| `auth.partial_session_ttl` | `5m` | Lifetime of the hashed, single-use continuation token while login awaits second-factor verification. |
| `server.database.driver` | `sqlite` | Database driver. The URL scheme selects the driver when `server.database.url` is configured. |
| `server.database.url` | empty | Database connection URL. `DATABASE_URL` can seed this value on first run. |
| `web.base_url` | empty | Public origin used when constructing absolute account verification and password-reset links. |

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

| Key | Default | Meaning |
| --- | --- | --- |
| `server.restore.max_archive_size` | `20GB` | Maximum size of one archive file. |
| `server.restore.max_expanded_size` | `50GB` | Maximum combined expanded size. |
| `server.restore.max_files` | `1000000` | Maximum number of archive entries. |
| `server.restore.max_path_length` | `4096` | Maximum archive path length in bytes. |

Byte sizes accept a bare byte count or a `KB`, `MB`, `GB`, or `TB` suffix.
Zero, negative, or malformed values fall back to their defaults with a warning.

## Legacy Import Limits

Legacy NNTP and Mailman imports read operator-provided files from
`{data_dir}/imports`. These limits are configured under `server.import` in the
merged configuration; file count, each regular file's size, and total
source bytes are checked before parsing:

| Key | Default | Meaning |
| --- | --- | --- |
| `server.import.max_archive_size` | `1GB` | Reserved for archive-based import formats. |
| `server.import.max_expanded_size` | `4GB` | Maximum combined size of source files. |
| `server.import.max_files` | `10000` | Maximum number of regular source files. |
| `server.import.max_file_size` | `512MB` | Maximum size of one source file. |
| `server.import.max_ratio` | `100` | Reserved for archive-based import formats. |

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
