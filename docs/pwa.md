# Install and offline use

GoSpool provides an installable progressive web app. On a supported browser,
open the public [Help page](https://gospool.dev/server/help) and follow its
browser-specific installation instructions. When the browser exposes its
install prompt, the Help page also offers an **Install** button. Installation
does not require an app store, account, or additional permission.

The app requires HTTPS for service worker features. Browsers do not enable
service workers for ordinary insecure HTTP origins; localhost is commonly
treated as a secure development origin.

## Offline behavior

The service worker caches versioned static files and a public page only after
that page has been opened successfully online. Eligible pages are public group
and article views and selected informational pages. Offline navigation serves
the cached page for the current theme, language, and consent variant, when one
is available. Otherwise GoSpool displays a translated offline page.

Sign-in and administration pages, pages with their own forms, personalized
responses, and API requests are not cached. GoSpool does not queue form
submissions or other changes made while offline. Reconnect and submit those
actions while online.

When an update is available, an installed app offers an update action in the
page banner. A regular browser tab applies the update automatically. The page
may reload after finishing an update; unsaved form edits defer that reload
until the update action is selected.
