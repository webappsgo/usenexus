# Development

## Requirements

- Docker with the `casjaysdev/go:latest` image.
- Make.

Go is built and tested only in the project Go container:

```sh
export PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/webappsgo/usenexus"
make test
make build
```

`make test` runs the Go CSS conformance test, `go vet`, `staticcheck`,
`govulncheck`, ShellCheck, `shfmt`, the Go tests with coverage, and the basic
Docker binary checks. The
project implementation standard is `AI.md`, with project-specific overrides
in `SPEC.md`. `IDEA.md` is the product behavior reference. For documentation
changes, install `docs/requirements.txt` in a Python environment and build the
site with `mkdocs build --strict` before submitting.

The binary integration checks run the server in a temporary Docker container.
They verify that `/server/healthz` returns formatted non-HTML output for
`Accept: text/plain` and server-rendered HTML for `Accept: text/html`. The Tor
and I2P bootstrap waits default to 300 and 600 seconds; set `TOR_WAIT` or
`I2P_WAIT` to change either timeout. A network-dependent bootstrap timeout is
reported as a skip after the health contract is checked. Set
`REQUIRE_OVERLAY=1` to fail instead of skipping when either overlay is not
healthy within its wait. For example:

```sh
TOR_WAIT=300 I2P_WAIT=600 REQUIRE_OVERLAY=1 tests/docker.sh
```

`make build` writes binaries to `$PROJECT_TMP_DIR/go/bin/`; `make release`
writes release artifacts to `$PROJECT_TMP_DIR/go/release/`. `make clean`
removes only those two output directories. Run the Go suite, quality gates, and
basic binary checks (which invoke `tests/run_tests.sh`) through the Makefile:

```sh
make test
```

Run the SSR, no-JavaScript, and full-browser end-to-end checks separately from
the commit gate by invoking the runner directly:

```sh
./tests/e2e.sh
```

This suite requires Docker and runs the test binary and headless Chrome on a
task-created internal Docker network with fixed internal IPs. It maps
`usenexus.test` to the application IP inside both containers so tests can follow
email links using the test hostname. The runner builds two server binaries so
the browser suite can verify a service-worker update between versions. Runtime
state and browser artifacts are stored in a private project-scoped temporary
directory. The runner removes that directory after a passing run and retains
it after failure and prints the artifact path to stderr.
`USENEXUS_E2E_TIMEOUT` sets the per-container timeout in seconds (default
`3600`). The Go E2E test process has a separate 45-minute timeout. Set
`USENEXUS_E2E_TEST_FILTER` to a Go test-name regular expression to select
which E2E tests run; the default `.` matches the complete suite.

The build and test scripts use the stable project-scoped temporary root
`${TMPDIR:-$HOME/.local/tmp}/webappsgo/usenexus/`. Disposable runtime data, logs,
and test output live under its `runs/` directory; successful runs remove their
task-created run directory.

The Docker and Incus suites also verify operator-token protection on the debug
routes: missing and wrong credentials return `401`, owner tokens return `403`,
the `server.token` from the test container's `secrets.yml` authenticates, and
query-string credentials are rejected. The deterministic `/debug/error500`
route returns `500` after successful authentication. The token is not printed
by the test scripts.

## Layout

- `src/config`: YAML configuration, defaults, and protected first-run secrets.
- `src/paths`: platform and container paths.
- `src/server`: HTTP routes, templates, auth, API, and GraphQL.
- `src/mode`: operational mode and debug precedence.
- `src/server/store`: database schema and persistence.
- `src/server/service`: article ingestion and cryptographic helpers.
- `src/client`: companion HTTP API client.
- `docker`: image and Compose definitions.
