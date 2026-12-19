# Command-line client

Build the server and client with `make build`; the client is written to
`$PROJECT_TMP_DIR/go/bin/usenexus-cli`.

```sh
export PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/usenexus"
export PATH="$PROJECT_TMP_DIR/go/bin:$PATH"
make build
```

The default CLI binary has no GUI libraries. A separate optional GUI artifact
is produced by CI for Linux, macOS, and Windows; it requires the platform
graphics loader. The configured `display.mode` can force `gui` or `tui`; in the
default binary, GUI support is unavailable and an explicit `gui` setting exits
with an error.

```sh
usenexus-cli [flags] COMMAND [arguments]
```

## Interactive interfaces

Running `usenexus-cli` without arguments opens the TUI when an interactive
terminal is available. Commands, `--help`, and `--version` use the CLI. With no
interactive terminal and no command, the client exits with a usage error. The
TUI exposes the supported command actions in the CLI command family order,
including subscriber email invitations and CSV import. Press `q` to quit, `?`
for help, `/` to filter, `r` to retry, and Tab or Shift+Tab to move through the
menu. After an invalid or revoked token response, the TUI blocks on a recovery
modal with re-login and quit choices. The not-yet-implemented server API actions
listed below remain unavailable.

The first interactive run asks for a server URL and saves it in the protected
CLI configuration.

## Commands

| Command | Result |
|---|---|
| `api` | Prints the API root response. |
| `status` | Reads protected operational status and build metadata. |
| `login` | Prompts for username/email and password, then stores the returned bearer token in protected config and token files. |
| `logout` | Removes cached bearer credentials. |
| `groups` | Lists public groups. |
| `groups show NAME` | Reads a group, including private groups with administrator access. |
| `groups create NAME [DESCRIPTION]` | Creates a group (administrator token required). |
| `groups update NAME KEY=VALUE...` | Updates group settings (administrator token required). |
| `groups delete NAME` | Deletes a group (administrator token required). |
| `groups articles NAME` | Lists recent article headers for a public group. |
| `articles show MESSAGE-ID` | Reads an article by Message-ID. |
| `articles search [KEY=VALUE...]` | Searches by `group`, `sender`, `subject`, RFC3339 `from`/`to`, and `limit`. |
| `articles cancel MESSAGE-ID` | Cancels an active article (administrator token required). |
| `tokens list` | Lists the current user's API tokens. |
| `tokens create NAME [SCOPE]` | Creates a token; scope defaults to `read`. |
| `tokens revoke ID` | Revokes a token. |
| `peers [list]` | Lists configured NNTP peers. |
| `peers show ID` | Reads a peer configuration and connection status. |
| `peers create hostname=HOST [KEY=VALUE...]` | Adds a peer; defaults are port `563`, TLS enabled, direction `both`, wildmat `*`, and enabled. |
| `peers update ID KEY=VALUE...` | Updates peer settings. |
| `peers delete ID` | Removes a peer. |
| `peers test ID` | Tests the peer's NNTP greeting, TLS, authentication, and capabilities. |
| `subscribers list GROUP` | Lists confirmed subscribers for a group (administrator or group moderator). |
| `subscribers add GROUP user_id=ID [delivery_mode=MODE]` | Adds an active, verified account; mode defaults to the group's configured default. |
| `subscribers invite GROUP email=ADDRESS [delivery_mode=MODE]` | Sends a confirmation request to an existing active, verified account. |
| `subscribers import GROUP FILE.csv [--dry-run]` | Imports CSV rows with `user_id,delivery_mode` columns; an empty mode uses the group's default. Uploads are limited to 1 MiB and 1000 rows. |
| `subscribers mode GROUP user_id=ID delivery_mode=MODE` | Changes a subscriber's delivery mode. |
| `subscribers remove GROUP user_id=ID` | Removes a subscriber. |
| `moderation list GROUP` | Lists pending articles for a group. |
| `moderation approve GROUP MESSAGE-ID` | Approves a held article. |
| `moderation reject GROUP MESSAGE-ID [REASON]` | Rejects a held article with an optional reason. |
| `moderation hold GROUP SENDER-PATTERN` | Holds matching sender posts for a group. |
| `moderation unhold GROUP SENDER-PATTERN` | Removes a sender hold. |
| `import inn spool_dir=DIR active_file=FILE [newsgroups_file=FILE] [peer_config_file=FILE] [group_filter=PATTERN] [--dry-run] [--skip-errors]` | Imports an INN spool and group metadata; optionally imports outbound peers from staged `innfeed.conf` entries. Peer credentials are not imported. |
| `import mailman2 lists_dir=DIR [list=NAME] [skip_archives=true] [mbox_file=FILE] [--dry-run] [--skip-errors]` | Imports Mailman 2 lists, members, and optionally archives. |
| `import mailman3 database_dsn=DSN [list=NAME] [mbox_file=FILE] [--dry-run] [--skip-errors]` | Imports Mailman 3 lists, members, and optionally an archive export; reads optional list/domain/site welcome/goodbye bodies from a staged `mailman3-template-map.json`. Reports unsupported archive/retention settings as warnings and does not infer announcement-only behavior when its source field is absent. |
| `import mbox mbox_file=FILE group=NAME [create_group=true] [--dry-run] [--skip-errors]` | Imports an mbox archive into a group. |
| `orgs list` | Lists organizations available to the authenticated account. |
| `orgs show SLUG` | Shows organization details. |
| `orgs create SLUG [KEY=VALUE...]` | Creates an organization where the configured creation policy allows it. |
| `orgs delete SLUG` | Deletes an organization when the caller is its owner. |
| `orgs members SLUG` | Lists organization members. |
| `orgs member-add SLUG username=NAME [role=ROLE]` | Adds an organization member. |
| `orgs member-role SLUG USER-ID role=ROLE` | Changes a member role. |
| `orgs member-remove SLUG USER-ID` | Removes an organization member. |
| `users list` | Lists regular accounts (administrator token required). |
| `users invite USERNAME EMAIL` | Creates a single-use user invite (administrator token required). |
| `users suspend USER-ID` / `users unsuspend USER-ID` | Changes account suspension (administrator token required). |
| `audit list|search [KEY=VALUE...]` | Queries audit records by actor, date, category, severity, IP, range, or text. |
| `audit export [format=json|csv] [KEY=VALUE...]` | Exports matching audit records. |
| `webhooks list` | Lists webhook endpoint metadata with signing secrets redacted. |
| `webhooks add HTTPS-URL events=EVENT,... secret_file=PATH` | Creates an endpoint; the URL must resolve only to public addresses, and the secret file must be regular, mode `0600`, and contain at least 32 characters. |
| `webhooks show ID` | Shows endpoint metadata and the latest 20 delivery records without payloads or secrets. |
| `webhooks logs ID [limit=1..100]` | Shows a bounded recent delivery history. |
| `webhooks enable|disable|delete ID` | Changes endpoint enabled state or removes its metadata. |
| `config reload` | Requests a server configuration reload (administrator token required). |

Migration commands require server administrator credentials and run on the
server. Stage source files under `{data_dir}/imports`; source paths such as
`spool_dir`, `lists_dir`, and `mbox_file` are relative to that directory.
Mailman 3 SQLite DSNs must point to a database under the same import directory.
Mailman 3 lists that normalize to the same target group name are rejected
before import, including same-named lists hosted on different domains.
The API returns a final import plan or summary rather than streaming progress.

Token commands require a user token with the corresponding scope. `login`
reads the password without echoing it and stores the returned session bearer
token with mode `0600`; `logout` removes the cached token from the active
configuration and default token file. A non-interactive command clears cached
credentials after an invalid-token response and exits with status `77`. In the
TUI, choose Re-login to open the secure `usenexus-cli login` prompt, or Quit to
exit. The TUI clears cached credentials, resumes the prior screen after a
successful login, and saves a failed state-changing request in the protected
`draft/` directory beside the CLI configuration so it can be recovered.

Peer commands require a server administrator bearer token. Peer settings accept
`hostname`, `port`, `tls`, `direction`, `auth_user`, `wildmat`, and `enabled`.
For authenticated peers, pass `password_file=PATH` using a regular file with no
group or world permissions; password values are never accepted as command-line
arguments. The file contents are used exactly as written; leading or trailing
whitespace, including a final newline, is rejected. An update can remove saved credentials with
`clear_password=true`.

Subscriber and moderation commands require an administrator credential or a
user account assigned as a moderator for the group. Delivery modes are
`realtime`, `digest`, `nomail`, and `announcement`. Subscriber add currently
accepts an existing verified account ID. Subscriber invitations only target
existing active, verified user accounts and use the confirmation email flow.
CSV imports require the header `user_id,delivery_mode`; use an empty mode to
select the group's configured default. `--dry-run` validates the entire file
without writing subscriptions. Webhook CRUD stores endpoint metadata and
encrypted signing secrets; events are queued durably, signed for delivery,
retried with bounded history, and exposed through the delivery-log commands.
Peer-state changes and TLS renewal/expiry checks also produce events. The
server supports INN/Mailman/mbox import; live config reload still needs some
runtime integrations. The audit API supports actor, resource type, date, category,
severity, IP, range, and text filters, with CSV and JSON export.

The client resolves a server in this order: `--server`,
`USENEXUS_SERVER_PRIMARY`, `DOMAIN` with `PORT`, `server.primary`,
`server.cluster` nodes, then the embedded `OfficialSite`. Each URL must return
this project's document from `/api/autodiscover`; an invalid explicit flag or
environment URL is an error, while a failed configured or default URL is
skipped. A verified flag URL is saved only when `server.primary` is empty or
invalid. Environment, `DOMAIN`/`PORT`, cluster and `OfficialSite` URLs are not
saved. If no URL passes, an interactive client opens first-run setup and
checks the entered URL before saving; non-interactive commands fail with the
URLs tried and setup instructions. `DOMAIN` may be a hostname or a full URL. A
hostname becomes HTTPS by default, HTTP when `PORT=80`, or uses the configured
port; `PORT` is ignored for full URLs. `USENEXUS_TOKEN` takes precedence over
the fallback `TOKEN` environment variable.

On startup, the client checks the verified server's autodiscovery response
for a compatible release. Interactive runs prompt before installing; set
`update.auto: true` to install silently on non-interactive runs. Use
`--update check` to inspect availability or `--update yes` to install
immediately. Downloads require HTTPS outside localhost, are SHA-256 verified,
and replace the executable atomically before restarting. A server-enforced
minimum version blocks commands when no compatible release is available.
Manual installation is allowed only when the running effective user owns the
regular, non-symlink executable and its install directory; Unix install
directories must also grant owner write permission. The CLI refuses an unsafe
target before downloading the release.
Server `--status` reports a persisted update result only when its successful
check is at most 48 hours old and matches the running version; otherwise it
reports `unknown` without contacting the release service.

The CLI falls back to configured cluster URLs on connection failures and
server errors after retries, but it does not refresh `server.cluster` from
health responses or promote a recovered node. Refreshing cluster health and
promoting a recovered node remain PART 33 gaps.

## Configuration and output

Flags are placed before the command. A command-line flag takes precedence over
its environment override, which takes precedence over the CLI configuration.
The only CLI configuration environment mappings are `USENEXUS_SERVER_PRIMARY`
(`server.primary`), `USENEXUS_SERVER_TIMEOUT` (`server.timeout`),
`USENEXUS_TOKEN` and `TOKEN` (`auth.token`, never saved to `cli.yml`),
`USENEXUS_OUTPUT_FORMAT` (`output.format`), `USENEXUS_OUTPUT_COLOR`
(`output.color`), `USENEXUS_OUTPUT_EMOJI` (`output.emoji`), and
`USENEXUS_DEBUG` (`debug`). `USENEXUS_SERVER_TIMEOUT` must
be a positive Go duration. Use `--token`, `--token-file`, `USENEXUS_TOKEN`, `TOKEN`, or
the protected configured token file for authentication. Token and
configuration files must be regular files with no group or world permissions.
`--user` supplies an `@user` or `+org` context for routes that support it.

`--output` accepts `json`, `plain`, `table`, `csv`, or `yaml`; `--json` is an
alias for JSON. `--color` accepts `auto` or any documented truthy or falsey
boolean value, using either `--color=value` or `--color value`. Color and
emojis require a capable stdout TTY; a non-empty `NO_COLOR` disables both, and
`TERM=dumb` disables both unless `--color` explicitly enables ANSI color.
`output.emoji: false` disables banner icons. Interactive TUI and GUI sessions
show a responsive startup banner; one-shot commands do not. `--version` and
`-v` print build metadata. `--update` accepts `check` or `yes` and cannot be
combined with a command. `--help` lists the available flags and commands.
`display.mode` accepts `auto`, `gui`, or `tui`; it is a configuration setting,
not a command-line mode flag.

## Shell completions

The server binary (`usenexus`) and client (`usenexus-cli`) can print completion
scripts and shell initialization commands. Completion scripts are available
for Bash, Zsh, Fish, PowerShell, and the `pwsh` alias. For example:

```sh
usenexus-cli --shell completions bash > usenexus-cli-completions.bash
eval "$(usenexus-cli --shell init)"
usenexus --shell completions fish > usenexus-completions.fish
```

When no shell is supplied, the command detects it from `SHELL`; if detection
fails, pass the shell explicitly. POSIX `sh`, `dash`, and `ksh` have no
completion script; their `init` command prints a harmless comment, while
`completions` returns a usage error.

```sh
usenexus-cli --server http://127.0.0.1:8080 --json groups
usenexus-cli --server http://127.0.0.1:8080 articles show '<message@example.test>'
```

Group creation, updates, deletion, and peer management require an administrator
bearer token. The configured operator token has administrator access and can be
passed with `--token`. Group updates accept settings such as `visibility` and
`default_delivery_mode`.

## Server maintenance commands

The server binary provides maintenance operations separately from
`usenexus-cli`. Create a full backup with:

`usenexus --maintenance setup` initializes missing first-run setup state without
replacing an existing configuration. On an installed server, root can select
`credentials` to start the setup-token recovery flow for the primary admin's
password and profile token, or select `mfa` to clear only that admin's
authenticator, recovery keys, passkeys, trusted devices, and sessions. Both
installed-server actions require an interactive terminal and typed
confirmation. Credential recovery keeps the marker until the web recovery
flow completes; a lost token response is recovered by running the command
again. MFA recovery is audited as `admin.mfa_disabled`.

```sh
usenexus --maintenance setup
usenexus --maintenance backup
```

Verify a named backup without changing live data:

```sh
usenexus --maintenance backup test usenexus_backup_2026-12-02.tar.gz
```

Without a filename, `backup test` verifies the newest full backup plus the
retained daily and hourly incrementals, including each incremental's full
base. It checks archive manifests and file hashes, applies restore limits,
extracts only into a private temporary directory, and runs SQLite integrity
checks when database snapshots are present. Encrypted archives prompt for a
password on an interactive terminal; non-interactive runs use
`USENEXUS_BACKUP_PASSWORD`. Passwords are never accepted as command-line
arguments for verification.

Restore an archive after stopping the server:

```sh
usenexus --maintenance restore usenexus_backup_2026-12-02.tar.gz
```

Omit the filename to select the newest full backup. Restore requires an
interactive terminal and the exact confirmation `RESTORE`; root may proceed
after confirmation, an empty SQLite database allows first-run restore, and
other operators must enter valid administrator credentials. The command
verifies and stages the archive before applying files. For encrypted archives,
`USENEXUS_BACKUP_PASSWORD` supplies the archive password; otherwise the command
prompts without echoing it. An encrypted restore also prompts for and confirms
a new scheduled-backup password, or reads `USENEXUS_BACKUP_PASSWORD_NEW`.
Passwords are not command-line arguments. The current host's operator token is
preserved when present; otherwise a newly generated token is shown once after
a successful restore.

Online restore from the administrator UI or API, full data-tree replacement,
remote-database restore semantics, and in-place server restart are not yet
implemented. See the [administration guide](admin.md) for backup controls and
the [configuration reference](configuration.md) for restore limits.

Rotate either project root secret without starting network listeners:

```sh
usenexus --maintenance secret rotate installation_secret --confirm installation_secret --reason "planned secret replacement"
usenexus --maintenance secret rotate encryption_key --confirm encryption_key --reason "planned encryption key replacement"
```

The command requires root or the configured `server.token`. A non-root
operator can enter the token at an interactive prompt or provide a mode-`0600`
token file with `--token-file`; `--token-file -` reads it from standard input.
Without `--confirm`, an interactive terminal prompts for the exact secret
name. Non-interactive runs must supply `--confirm`. Reasons must be 10–500
characters. The command writes the same audit event as the administrator
rotation form and refuses a second rotation while the previous key is in its
grace period.
