# usenexus

[![CI](https://github.com/webappsgo/usenexus/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/usenexus/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/usenexus)](https://github.com/webappsgo/usenexus/releases)
[![License](https://img.shields.io/github/license/webappsgo/usenexus)](LICENSE.md)

## About

This is the source repository: [github.com/webappsgo/usenexus](https://github.com/webappsgo/usenexus).

usenexus is a free and open-source Usenet server and discussion mailing-list
product with built-in SMTP list ingestion and delivery. It removes the need
for a separate SMTP-to-list bridge. Its SMTP service is never a general-purpose
relay: it accepts hosted list destinations and delivers list traffic plus
server-admin notices to managed users. Community peering prospects for text
feeds are documented in IDEA.md; operators must verify terms and arrange and
enable each peer themselves.

The current implementation includes NNTP/NNTPS access, inbound
email-to-group delivery, a shared web archive, subscriber accounts, scoped user
API tokens, double-opt-in subscriptions, and durable real-time subscriber email
delivery. Configured NNTP peers support
authenticated TLS inbound feeds, NEWNEWS-based passive pull, queued outbound
push with retry, wildmat filters, per-group peering controls, article age
cutoff, and per-connection article/byte rate holds. Peer control messages are
held for administrator review before group changes are applied. Posts to
moderated groups are held in a CSRF-protected server-rendered moderator queue;
approval publishes and fans out the article. Daily subscriber digests are
queued and retried, with weekly and count- or size-threshold windows available.
Administrators can assign group moderators through the server-rendered Groups
page. Non-member posting defaults to moderation and can be configured per group
with sender address/glob overrides; confirmed subscribers and verified
allowlisted senders can bypass the hold, while emergency moderation holds every
post. Email-based one-click moderation and other mailing-list workflows remain
incomplete.
Prometheus reports
connected peers, peer articles in/out, and queued peer deliveries.

## Current features

- Server-rendered public group and article archive pages.
- Public Atom/RSS feeds for the archive and each public group, with private
  group filtering and conditional HTTP caching.
- Privacy and terms pages with deployment-configured disclosures and terms text.
- Server-rendered cookie consent and scheduled site-wide announcements, managed from the administrator panel.
- Installable progressive web app with offline access to previously opened,
  eligible public pages; private pages and API responses are never cached.
- NNTP reader commands for public groups and articles, with STARTTLS on the
  plain NNTP port and an optional NNTPS listener. `AUTHINFO USER/PASS` is
  accepted on encrypted NNTP sessions for verified, unsuspended regular-user
  records. Regular-user registration can create eligible accounts when the
  registration mode is `open`; posting is refused by default until such an
  account is verified and authenticated.
- Versioned JSON API, read-only GraphQL, health checks, and authenticated
  Prometheus, Grafana, and Loki monitoring endpoints.
- Built-in, database-backed scheduling with restart catch-up, run history, and
  a server-rendered administrator task page at
  `/server/{admin_path}/scheduler`; task settings and history are also exposed
  through the versioned administrator API.
- Server-rendered peer configuration at `/server/{admin_path}/peers` and
  bearer-authenticated peer management and connectivity checks at `/api/v1/peers`.
- First-run administrator setup, password login, TOTP MFA, and recovery keys.
- Regular-user registration, sign-in, profile and password settings, active
  session revocation, user API tokens, and administrator-issued invitations.
- Server-rendered subscription join and management pages, email confirmation,
  member preferences, and persistent retrying real-time article fanout.
- RFC 2369 mailing-list headers and RFC 8058 one-click unsubscribe when a
  public HTTPS origin and matching active DKIM key are configured.
- Inbound SMTP list posting at `list+group@domain`, plus confirmed email
  commands at group request and global command addresses. The listener limits
  message size, recipients, and connections. SMTP MX listens on port 25 and
  supports optional STARTTLS and TLS-only AUTH when a valid certificate is
  configured. Authenticated submission uses STARTTLS on 587 or implicit TLS on
  465. Refused transactions receive an
  SMTP error; the server never relays arbitrary mail or generates a bounce or
  follow-up rejection email. Each listener uses its configured port and does
  not switch to an alternate port if binding fails.
- SQLite by default, with PostgreSQL support.
- Scheduled and manual backups, archive verification, and an offline
  administrator-authorized CLI restore command. Browser/API restore, complete
  data-tree replacement, and remote-database restore behavior remain
  incomplete; see the [CLI](docs/cli.md) and [admin](docs/admin.md) guides.
- User and organization custom domains with TXT ownership checks, public-page
  routing, Let's Encrypt HTTP-01/TLS-ALPN-01 certificates, and encrypted
  Cloudflare DNS-01 credentials for wildcard or firewalled domains.
- Companion CLI for group and peer administration, subscriber management,
  moderation, article operations, user and organization administration, audit
  queries, and protected sign-in. See `docs/cli.md` for supported routes and
  server-side API gaps.

Outbound SMTP supports account verification, password reset, and username
reminders when a working relay is configured under the `notify.email` settings.
Administrators can
configure and test the relay at `/server/{admin_path}/email` and manage embedded
email templates there. `SMTP_*` variables seed the saved settings on first run
only; later changes are ignored until the settings are changed in the admin
panel or configuration files. Without a working relay, email is disabled and
registration skips verification. `realtime` delivery and daily, weekly, and threshold-triggered
`multipart/digest` messages are implemented. Email-based review remains
incomplete. Inbound and queued outbound NNTP
peer feeds use configured wildmat filters and per-group peering controls. Peer
`newgroup`, `rmgroup`, and `checkgroups` messages are held for explicit
administrator review and recorded in the audit log.
This build is not ready for production use as a public news server.

## Production deployment

### Docker Compose

Run Compose from a dedicated deployment directory, separate from the source
checkout:

```sh
mkdir -p /opt/usenexus && cd /opt/usenexus
curl -q -LSsf -O https://raw.githubusercontent.com/webappsgo/usenexus/main/docker/docker-compose.yml
docker compose up -d
```

The Compose file publishes HTTP, NNTP, NNTPS, and inbound SMTP ports and starts
Valkey for the configured cache. Configuration and application data are stored
in `volumes/` beneath the deployment directory. Review published ports and bind
addresses in the Compose file before exposing the service outside the host.

### Binary

Build the server in the project Go container, then run it with operator-owned
configuration and data directories:

```sh
export PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/usenexus"
make build
"$PROJECT_TMP_DIR/go/bin/usenexus" --config /path/to/config --data /path/to/data
```

The default HTTP, NNTP, and SMTP MX ports (80, 119, and 25) require privileges
on Unix-like systems. SMTP submission uses ports 465 and 587 when TLS is
configured. Use a service manager or configure unprivileged ports when
appropriate.

### systemd and other service managers

On a supported host, install, enable, and start the service with:

```sh
sudo "$PROJECT_TMP_DIR/go/bin/usenexus" --service install
```

The binary detects the available service manager and installs its service
definition. Run `"$PROJECT_TMP_DIR/go/bin/usenexus" --service help` to see the supported
operations and current status.

## Client

Build the server and CLI in the project’s Go container:

```sh
export PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/usenexus"
export PATH="$PROJECT_TMP_DIR/go/bin:$PATH"
make build
```

Start the server with defaults (HTTP port 80, HTTPS port 443, NNTP port 119,
SMTP MX port 25, and submission ports 465 and 587 when TLS is configured):

```sh
"$PROJECT_TMP_DIR/go/bin/usenexus"
```

For unprivileged local ports:

```sh
PORT=8080,8443 NNTP_PORT=1119 SMTP_IN_PORT=2525 \
  SMTP_SUBMISSION_PORT=5870 SMTP_SMTPS_PORT=4650 "$PROJECT_TMP_DIR/go/bin/usenexus"
```

On first start the server creates its configuration and displays the one-time
setup token only on an interactive operator terminal. Open
`http://127.0.0.1:8080/server/administration/setup` (or
`/server/{admin_path}/setup` when the admin path is customized) to complete the
setup wizard. If no interactive terminal is available, the token hash remains
pending; root can rotate the token with `--maintenance setup-token` from an
interactive terminal. The token digest is removed after setup succeeds.

The CLI is built as `$PROJECT_TMP_DIR/go/bin/usenexus-cli`. Running it without
arguments opens the TUI when an interactive terminal is available. A separate
optional GUI artifact is built by CI for Linux, macOS, and Windows; it is
dynamically linked and requires the platform graphics loader. Its `display.mode`
configuration accepts `auto`, `gui`, or `tui`. The TUI and GUI include the
currently supported actions for groups, articles, tokens, peers, subscriber
add/invite/CSV import, moderation, users, organizations, audit records, webhook
endpoints, and delivery history. Webhook events are signed and queued durably
with bounded retry history. Peer-state changes and TLS renewal/expiry checks
also produce webhook events. CLI self-update and TUI authentication recovery are
implemented; recovery clears an invalid cached token, saves an interrupted
state-changing request as a private draft, and offers re-login. Cluster health
refresh and promotion remain incomplete. CLI import
supports INN, Mailman 2/3, and mbox through the server-admin API, with source
files placed under `DATA_DIR/imports`. INN imports can also load supported
outbound peer entries from a staged `innfeed.conf`; peer credentials must be
configured separately. The configuration reload endpoint is
available, while some runtime integrations such as ACME renewal settings still
need completion. See
[CLI documentation](docs/cli.md) for the command tree and exact coverage gaps.
The client supports English (`en`), Spanish (`es`), French (`fr`), Arabic
(`ar`), German (`de`), Italian (`it`), Chinese (`zh`), and Japanese (`ja`);
all eight catalogs are embedded in the binaries.
Group creation, updates, deletion, peer
management, subscriber administration, moderation, and user administration
require an administrator or appropriately assigned group moderator credential.
For example:

```sh
usenexus-cli --server http://127.0.0.1:8080 groups
usenexus-cli --server http://127.0.0.1:8080 --token "$USENEXUS_TOKEN" groups create comp.example "Example group"
usenexus-cli --server http://127.0.0.1:8080 --token "$USENEXUS_TOKEN" groups update comp.example visibility=private
usenexus-cli --server http://127.0.0.1:8080 --token "$USENEXUS_TOKEN" groups show comp.example
usenexus-cli --server http://127.0.0.1:8080 --token "$USENEXUS_TOKEN" groups delete comp.example
```

## Configuration

The server creates `server.yml` on first start and merges ordered `.yml`/`.yaml`
drop-ins from `server.d/`. It writes setting changes to the file supplying each
value and creates no drop-ins except the generated Cluster Mode `cluster.yml`.
Unknown keys are warned and ignored; explicit `null`
and duplicate keys reset only their setting. Invalid YAML keeps the last valid
file copy, or uses built-in defaults when none exists, then re-merges current
drop-ins and secrets. See the
[configuration guide](docs/configuration.md) for listener, user-registration,
custom-domain, and environment settings. The
HTTPS listener defaults to port 443; a trusted front proxy can terminate TLS
instead. NNTP credentials are accepted after STARTTLS or over NNTPS.
Inbound SMTP can use the configured TLS certificate for STARTTLS. Outbound SMTP
uses the configured `notify.email` relay and TLS mode.

## API

- API root: `/api/v1`
- Health: `/api/v1/server/healthz`
- Unversioned health: `/api/healthz`
- OpenAPI JSON: `/api/v1/server/swagger`
- GraphQL endpoint: `/api/v1/server/graphql`
- GraphQL browser page: `/server/docs/graphql`

Replace `https://YOUR_SERVER` with the server URL when running a request, for
example `curl -q -LSsf https://YOUR_SERVER/api/v1/server/healthz`.

Only public reads are available without an administrator session. See the
[API guide](docs/api.md) for request and response details.

## Other

### Documentation

See the [operator documentation](docs/index.md) for installation,
administration, security, integrations, and development.

## Development

Build in the required Go container with `make build`. The primary implementation
backlog is in `TODO.AI.md`; `AI.md` defines the required project baseline and
`SPEC.md` records project-specific overrides.

Run the on-demand browser end-to-end suite separately with `./tests/e2e.sh`.
It requires Docker and runs the server and headless Chrome on an isolated
Docker network with fixed internal IPs. It maps `usenexus.test` to the server
inside both containers so email links use the test hostname. It builds two
server versions to verify service-worker update behavior. The runner also
checks pages without JavaScript. Set `USENEXUS_E2E_TIMEOUT` to change the
per-container timeout (default `3600` seconds). On failure, it retains browser
artifacts in its printed private temporary directory. The Go E2E test process
has its own 45-minute timeout. Set `USENEXUS_E2E_TEST_FILTER` to a Go test-name
regular expression to run a subset of the E2E tests; it defaults to `.` and
runs the complete suite.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at your
own risk.

- **No Warranty**: The authors are not responsible for damages, data loss, or
  other issues arising from use of this software.
- **Not Professional Advice**: This software does not constitute legal,
  financial, medical, or other professional advice.
- **Third-Party Services**: If the software connects to external APIs or
  services, their terms of service apply separately.
- **Security**: The project follows security practices, but no software is
  guaranteed to be free of vulnerabilities.
- **Production Use**: The project remains under active development. Review the
  documentation and test it in a controlled environment before relying on it
  in production.

By using this software, you acknowledge that you have read and understood this
disclaimer.

## License

usenexus is distributed under the MIT License. See [LICENSE.md](LICENSE.md).
