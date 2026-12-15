# usenexus

usenexus is a self-hosted Usenet server and discussion mailing-list product
with built-in SMTP list ingestion and delivery. It replaces the separate
news-server, list-manager, and SMTP-to-list bridge setup with one service. Each
hosted newsgroup has one canonical article archive available through NNTP,
email delivery, and the web interface. Operators can run private communities
or exchange selected groups with other news servers.

## Available features

- Server-rendered public group and article archive pages, with public Atom and
  RSS feeds and private-group filtering.
- NNTP/NNTPS read access, STARTTLS, and authenticated posting controls for
  verified regular-user accounts.
- TLS-authenticated inbound and queued outbound peer feeds with per-peer
  wildmat filters and per-group peer-exchange controls.
- Subscriber registration, double-opt-in group subscriptions, account settings,
  and durable real-time article delivery by email.
- Administrator setup and login, TOTP MFA, user and organization management,
  custom domains, and TLS certificate management.
- Server-rendered cookie consent and configurable site-wide announcement banners.
- An installable progressive web app with offline copies of eligible public pages.
- A versioned REST API, read-only GraphQL, OpenAPI/Swagger, authenticated
  monitoring endpoints, and a companion CLI.
- Inbound list email, outbound SMTP settings, scheduler controls, GeoIP and
  rate-limit administration, and optional Tor and I2P overlays.

## Current limitations

Web review of held articles, subscriber trust bypass, per-group non-member
policies and sender overrides, emergency moderation, and daily, weekly, and
threshold subscriber digests are available. The implemented NNTP command set
includes RFC 3977 commands and RFC 4644 streaming commands, with XOVER, XHDR,
and XPAT compatibility aliases. Some optional `LIST` metadata variants return
empty lists, and email-based moderation is not available yet.
See the [development guide](development.md) and [CLI guide](cli.md) for the
implemented surface and its limits. The README also summarizes the current
release state.

The server renders pages without requiring JavaScript. Form actions show
server-rendered status or error feedback after redirects; browser scripts
enhance forms and navigation where available. Browser-facing error pages use
the same themed shell, while API errors retain their negotiated response
format. Protocol, administration, and deployment details are documented in
the guides below.

usenexus can be installed from supported browsers. Previously visited public
pages may also be available offline; private pages and API data are never
stored for offline use. See the [PWA guide](pwa.md) for the supported behavior.

## Guides

- [Installation](installation.md)
- [Install and offline use](pwa.md)
- [Configuration](configuration.md)
- [Custom domains](custom-domains.md)
- [Public feeds](feeds.md)
- [HTTP API](api.md)
- [Command-line client](cli.md)
- [Administrator access](admin.md)
- [Organizations](organizations.md)
- [Security](security.md)
- [GeoIP country controls](geoip.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translating](translating.md)
- MCP endpoint: `/server/mcp`

## Links

- [Project repository](https://github.com/webappsgo/usenexus)
- OpenAPI document: `/api/v1/server/swagger`
- GraphQL explorer: `/server/docs/graphql`
- [MIT License](https://github.com/webappsgo/usenexus/blob/main/LICENSE.md)
