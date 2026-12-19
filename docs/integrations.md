# Integrations

## Available

- SQLite is the default database.
- PostgreSQL, MySQL/MariaDB, Microsoft SQL Server, and libSQL are supported by
  the storage package. Remote database connections use the configured driver
  and URL; libSQL is single-instance only.
- Plain NNTP listens on port 119 by default and supports STARTTLS when TLS is
  enabled with a valid certificate. NNTPS on port 563 is also available under
  those TLS conditions.
- Inbound SMTP receives posts at `list+group@{server.fqdn}` and injects them
  into matching public groups. Email commands are accepted at
  `{group}-request@{server.fqdn}`, `commands@{server.fqdn}`, and
  `list+commands@{server.fqdn}`; a recognized first-line command sent to
  `list+group@{server.fqdn}` is also accepted. `SUBSCRIBE [group]` uses the
  group's configured default delivery mode, `UNSUBSCRIBE [group]` removes the
  subscription, `DIGEST [group]` selects digest delivery, and `HELP` lists the
  command syntax. Group-specific addresses allow the group argument to be
  omitted. Each command requires a single-use confirmation link sent to the
  verified primary email of an active account. SMTP MX uses its configured
  port (25 by default) and never switches to an alternate port. Authenticated
  submission uses STARTTLS on port 587 or implicit TLS on port 465 when a valid
  certificate is configured. Bind failures disable only the affected listener.
- Inbound SMTP is list-ingestion only; SMTP AUTH and trusted source networks
  authorize list posting, never arbitrary recipients, user-to-user mail, or
  outbound relaying. Outbound list delivery and server-admin notices use the
  configured direct-MX or relay path, with relay authentication optional.
  Refused SMTP transactions receive an in-transaction error; the server never
  generates a bounce, NDR, or follow-up rejection email.
- Outbound SMTP can deliver registration verification and password-reset
  messages through the `notify.email` SMTP settings. The relay is tested at startup;
  account-email delivery is disabled if the handshake fails. The sender applies
  the configured TLS mode and builds RFC 5322 multipart messages. Default
  notification templates are embedded in the server; overrides in
  `{config_dir}/template/email/email_verify.tmpl` and
  `{config_dir}/template/email/password_reset.tmpl` are read on every send.
  Moderated membership uses `subscription_request.tmpl` for moderator alerts
  and `subscription_request_confirm.tmpl` for requesters after email
  confirmation; custom files with those names are read on every send.
  Each template starts with `Subject: ...`, then a `---` separator and a
  plain-text body. Account templates use `{verify_link}` or `{reset_link}` as
  appropriate, plus `{recipient_email}`, `{app_name}`, `{fqdn}`, and `{expires}`;
  the HTML alternative is generated from the rendered text.
- Confirmed `realtime` subscriptions receive accepted articles through a
  durable outbound queue. `digest` subscriptions receive RFC 2046
  `multipart/digest` batches on the group's daily (default), rolling weekly, or
  threshold schedule. Thresholds can use article count, accumulated message
  size, or either configured trigger. Queue rows are created with article
  links, duplicate Message-IDs do not enqueue a second copy, and failed sends
  retry with exponential backoff capped at 24 hours. The worker handles up to
  50 deliveries per 15-second pass. `nomail` keeps the subscription active for
  NNTP reading while suppressing email. `announcement` subscriptions receive
  only posts authored by a group moderator or server administrator.
- Outbound article and digest mail includes RFC 2369 list headers. When a
  validated public HTTPS origin and active DKIM key matching the configured
  From domain are available, it also includes RFC 8058 one-click unsubscribe;
  the DKIM signature covers both unsubscribe headers. Mail clients POST the
  one-click form value to `/users/unsubscribe/{token}`. Browser GET requests
  show a confirmation page and do not unsubscribe.
- The HTTP API supports JSON and a read-only GraphQL endpoint. The OpenAPI JSON
  document is at `/api/v1/server/swagger`; interactive Swagger UI is at
  `/server/docs/swagger`; GraphQL is at `/server/docs/graphql` and
  `/api/v1/server/graphql`.
- Public discovery includes `/robots.txt`, `/sitemap.xml`, and the registered
  `/.well-known/security.txt`, `/.well-known/pgp-key.asc`,
  `/.well-known/change-password`, and `/.well-known/llms.txt` resources.
  Sitemap URLs are absolute for the current request origin and include only
  public pages allowed by `robots.txt`, public groups, public organizations,
  public profiles, and active, unexpired articles in public groups. Article
  permalinks carry their stored creation date as `lastmod`; private-group and
  expired article URLs are omitted.
  Private groups, account settings, authentication pages, administrator pages,
  and the contact form are excluded. Sites with more than 50,000 URLs receive
  numbered sitemap files referenced by `/sitemap.xml`.
- Provider configuration and linked-identity management are available for
  OIDC, LDAP, and SAML. LDAP linked-account login is implemented. Native OIDC
  and SAML authorization exchanges, complete identity mapping, and signed SAML
  logout remain incomplete; enabling those providers does not yet provide a
  complete browser sign-in flow.
- Administrators can manage webhook endpoints through the versioned API. The
  delivery worker validates destinations, signs requests, and retries queued
  events. Custom-domain TLS can use ACME; certificate issuance and renewal
  controls are available in the administration interface.

### NNTP reader

The reader supports `CAPABILITIES`, `HELP`, `QUIT`, `DATE`, `MODE READER`,
`LIST ACTIVE`, `LIST ACTIVE.TIMES`, `LIST NEWSGROUPS`, `LIST OVERVIEW.FMT`,
`GROUP`, `LISTGROUP`, `ARTICLE`, `HEAD`, `BODY`, `STAT`, `NEXT`, `LAST`,
`OVER`, `XOVER`, `HDR`, `XHDR`, `STARTTLS`, and `POST`. Only public groups are exposed.
`AUTHINFO USER/PASS` is available only on encrypted NNTP sessions, either after
STARTTLS or over NNTPS. It checks verified, unsuspended regular-user credentials.
NNTP posting follows RFC 3977 multiline framing: article lines and the terminating
dot line must use CRLF, and bare CR, bare LF, and NUL octets are rejected.
Regular users can register (when mode is `open`), sign in, and manage their
profile, password, sessions, and API tokens. Unauthenticated `POST` receives
`480 authentication required` by default. With posting authentication disabled,
non-member posts follow each public group's policy, which defaults to `hold`;
groups can hold, reject, silently discard, or accept them. Permanent message or
posting-policy failures receive an SMTP 5xx response; temporary article-storage
failures receive 451 so the sending server can retry. Rejections never generate
a bounce or follow-up email. Authenticated confirmed subscribers and verified allowlisted
sender addresses can bypass the ordinary hold, while emergency moderation
always queues posts. The implemented command set includes
IHAVE, STREAMING, CHECK, TAKETHIS, NEWNEWS, NEWGROUPS, XPAT, and LIST variants.
Peer configuration is available in the server-rendered `/server/{admin_path}/peers`
page and authenticated `/api/v1/peers` endpoints. Authenticated TLS peers can
push articles with IHAVE or STREAMING; configured
inbound peers are also pulled with NEWNEWS and ARTICLE. Outbound articles are
queued and retried by the `peer_feed_retry` scheduler task. Wildmat filters and
each group's peer-exchange setting apply in both directions. The
`nntp.peer_articles_per_minute` and `nntp.peer_bytes_per_minute` settings impose
per-connection limits and a temporary hold. Peer control messages are held
for administrator review at `/server/{admin_path}/peer-controls`; approval is
required before group changes are applied. Moderated articles can be reviewed
through the server-rendered `/groups/{group}/queue` page by a group moderator or
server administrator. Server administrators can promote or demote active,
verified users through the Groups page and moderator-management API. Email-based
review and rejection notifications are not implemented yet. Prometheus exports connected peer counts,
inbound/outbound article counters, and outbound queue depth. If `nntp.auth_required_for_read` is enabled,
authenticated content reads require STARTTLS or NNTPS; plaintext NNTP cannot
authenticate.

## Migration and email administration

The server supports INN spool, Mailman 2, Mailman 3, and mbox imports through
the CLI and authenticated import API. INN imports can also read supported
`innfeed.conf` peer entries and create enabled outbound peers; peer credentials
are intentionally omitted and must be configured separately. Imports support
dry runs, progress summaries, bounded error reporting, and skip-errors mode.
Mailman 3 source lists that normalize to the same target group name are rejected
before import, including same-named lists hosted on different domains.
Mailman imports preserve available per-list moderation, reply-to, message-size,
MIME allowlist, autoresponse, subject-prefix, footer, and membership settings.
Mailman 2 also imports welcome and goodbye text when those values are present in
`config.pck`. Mailman 3 list, domain, and site welcome and goodbye URI overrides
can be imported from `mailman3-template-map.json` in the staged source
directory. Mailman resolves those scopes in list, domain, then site order. Each
map entry identifies its `scope`, source `context` (list ID, mail host, or
empty for the site), template `name`, and lowercase SHA-256 digest of the exact
source URI's UTF-8 bytes, then names a UTF-8 body file relative to
`{data_dir}/imports`. The raw URI is not stored in the map. Files are limited
to 256 KiB, and the server does not fetch HTTP or other template URIs. Unmapped
custom templates fail the import unless `--skip-errors` is selected; Mailman
built-in welcome and goodbye templates use target defaults when no custom URI
is inherited. For Mailman 3, `allow_list_posts=false` imports as
announcement-only posting and `true` imports as ordinary posting. Missing or
NULL values do not imply announcement-only behavior and appear as warnings;
invalid explicit values fail the list unless `--skip-errors` is selected, in
which case the list is skipped and reported. Mailman archive privacy
(`archive_policy`) and source retention values do not map to target group
visibility or retention. Import warnings preserve those source field values
for review instead of silently converting them. Mailman 2 has no portable
retention or announcement-only setting. Import reports include up to 100
warnings in both dry-run and applied API results.
Configured autoresponses are sent to non-subscriber posting addresses, use the
group subject prefix, and are suppressed for bulk/list/junk precedence or
automated messages to prevent mail loops.

Outbound SMTP delivers account verification, password-reset, and configured
notification messages. The administration interface can list, preview, update,
and reset embedded email templates at `/server/{admin_path}/email/templates`.
Administrators can configure and test the relay at `/server/{admin_path}/email`.
