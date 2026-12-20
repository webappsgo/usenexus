PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$(PWD)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$(shell dirname "$(PWD)")")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
TEST_FILTER ?=
TEST_PACKAGES ?= ./...
TEST_RUN ?= TestPublicGroupPageHidesPrivateGroups
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR = $(PROJECT_TMP_DIR)/go/bin
RELDIR = $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build

DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)
PROJECT_URL := $(shell git remote get-url origin 2>/dev/null | sed -E 's/\.git$$//')
MAINTAINER_NAME := $(shell sed -n 's/^maintainer_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
MAINTAINER_EMAIL := $(shell sed -n 's/^maintainer_email:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l

GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app -v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(BINDIR):$(BINDIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod -v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app -e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) -e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build test release docker clean help license-report

build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@echo "Building debug binaries, version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c 'set -eu; RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/build-XXXXXX"); trap '\''rm -r -- "$$RUN_DIR"'\'' EXIT; mkdir -p "$$RUN_DIR/tmp"; export TMPDIR="$$RUN_DIR/tmp"; go mod tidy; go mod download; mkdir -p "$$RUN_DIR/generated-api"; go run ./src/swagger/cmd/generate -output "$$RUN_DIR/generated-api/openapi.json"; cmp src/swagger/openapi.json "$$RUN_DIR/generated-api/openapi.json"; go run ./src/graphql/cmd/generate -output "$$RUN_DIR/generated-api/schema.graphql"; cmp src/graphql/schema.graphql "$$RUN_DIR/generated-api/schema.graphql"; echo "Building $(PROJECT_NAME) (local platform)..."; GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; if [ -d src/client ]; then GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; fi; for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; if [ "$$OS" = windows ]; then EXT=".exe"; fi; echo "Building server $$OS/$$ARCH..."; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; if [ -d src/client ]; then echo "Building CLI $$OS/$$ARCH..."; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; done'
	@echo "Build complete: $(BINDIR)/"

release:
	@mkdir -p $(RELDIR) $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@if [ -d $(RELDIR) ]; then rm -r -- $(RELDIR); fi
	@mkdir -p $(RELDIR)
	@echo "Building production binaries, version $(VERSION)..."
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c 'set -eu; RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/release-XXXXXX"); trap '\''rm -r -- "$$RUN_DIR"'\'' EXIT; mkdir -p "$$RUN_DIR/tmp"; export TMPDIR="$$RUN_DIR/tmp"; go mod tidy; go mod download; mkdir -p "$$RUN_DIR/generated-api"; go run ./src/swagger/cmd/generate -output "$$RUN_DIR/generated-api/openapi.json"; cmp src/swagger/openapi.json "$$RUN_DIR/generated-api/openapi.json"; go run ./src/graphql/cmd/generate -output "$$RUN_DIR/generated-api/schema.graphql"; cmp src/graphql/schema.graphql "$$RUN_DIR/generated-api/schema.graphql"; for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; if [ "$$OS" = windows ]; then EXT=".exe"; fi; echo "Building server $$OS/$$ARCH..."; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; done'
	@printf '%s\n' "$(VERSION)" > $(RELDIR)/version.txt
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='*.tar.gz' -czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .
	@cd $(RELDIR) && sha256sum * > sha256.txt && sha512sum * > sha512.txt
	@echo "Release build complete: $(RELDIR)/"

docker:
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@$(GO_DOCKER) sh -c 'set -eu; RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/docker-XXXXXX"); trap '\''rm -r -- "$$RUN_DIR"'\'' EXIT; mkdir -p "$$RUN_DIR/tmp"; export TMPDIR="$$RUN_DIR/tmp"; go mod download; mkdir -p "$$RUN_DIR/generated-api"; go run ./src/swagger/cmd/generate -output "$$RUN_DIR/generated-api/openapi.json"; cmp src/swagger/openapi.json "$$RUN_DIR/generated-api/openapi.json"; go run ./src/graphql/cmd/generate -output "$$RUN_DIR/generated-api/schema.graphql"; cmp src/graphql/schema.graphql "$$RUN_DIR/generated-api/schema.graphql"'
	@echo "Building Docker image $(VERSION)..."
	@docker buildx version >/dev/null 2>&1 || { echo 'docker buildx required' >&2; exit 1; }
	@docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
	@docker buildx build -f docker/Dockerfile --load \
		--build-arg VERSION="$(VERSION)" --build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		--label "maintainer=$(MAINTAINER_NAME) <$(MAINTAINER_EMAIL)>" \
		--label "org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.title=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.description=$(PROJECT_NAME) - standard image (alpine)" \
		--label "org.opencontainers.image.licenses=MIT" \
		--label "org.opencontainers.image.created=$(BUILD_DATE)" \
		--label "org.opencontainers.image.version=$(VERSION)" \
		--label "org.opencontainers.image.schema-version=$(VERSION)" \
		--label "org.opencontainers.image.revision=$(COMMIT_ID)" \
		--label "org.opencontainers.image.url=$(PROJECT_URL)" \
		--label "org.opencontainers.image.source=$(PROJECT_URL)" \
		--label "org.opencontainers.image.documentation=$(PROJECT_URL)" \
		--label "org.opencontainers.image.vcs-type=Git" \
		--label "com.github.containers.toolbox=false" \
		--annotation "manifest:maintainer=$(MAINTAINER_NAME) <$(MAINTAINER_EMAIL)>" \
		--annotation "manifest:org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.title=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.description=$(PROJECT_NAME) - standard image (alpine)" \
		--annotation "manifest:org.opencontainers.image.licenses=MIT" \
		--annotation "manifest:org.opencontainers.image.created=$(BUILD_DATE)" \
		--annotation "manifest:org.opencontainers.image.version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.schema-version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.revision=$(COMMIT_ID)" \
		--annotation "manifest:org.opencontainers.image.url=$(PROJECT_URL)" \
		--annotation "manifest:org.opencontainers.image.source=$(PROJECT_URL)" \
		--annotation "manifest:org.opencontainers.image.documentation=$(PROJECT_URL)" \
		--annotation "manifest:org.opencontainers.image.vcs-type=Git" \
		--annotation "manifest:com.github.containers.toolbox=false" \
		-t $(REGISTRY):$(VERSION) -t $(REGISTRY):latest .
	@docker run --rm --no-healthcheck --name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) --memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) --entrypoint sh $(REGISTRY):$(VERSION) -c 'for c in bash curl tor i2pd tini; do command -v "$$c" || exit 1; done'
	@set -eu; container_name=$(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8); container_id=$$(docker run -d --rm --no-healthcheck --name "$$container_name" --memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) -p 127.0.0.1::80 $(REGISTRY):$(VERSION)); \
		trap 'if [ -n "$$container_id" ]; then docker stop --timeout 15 "$$container_id" >/dev/null 2>&1 || true; fi' 0; \
		port=$$(docker port "$$container_id" 80/tcp | sed 's/.*://'); state=; \
		for attempt in $$(seq 1 180); do \
			body=$$(curl -fsS -H 'Accept: application/json' "http://127.0.0.1:$$port/api/v1/server/healthz" 2>/dev/null || true); \
			state=$$(printf '%s' "$$body" | sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p'); \
			if [ "$$state" = healthy ]; then docker stop --timeout 15 "$$container_id" >/dev/null; container_id=; exit 0; fi; \
			if [ "$$state" = error ]; then echo 'ERROR: Tor health check failed' >&2; exit 1; fi; \
			if [ "$$state" = unavailable ]; then \
				if [ "$${REQUIRE_OVERLAY:-0}" = 1 ]; then echo 'ERROR: Tor is unavailable' >&2; exit 1; fi; \
				if docker exec "$$container_id" curl -fsS --max-time 5 https://example.com >/dev/null 2>&1; then echo 'ERROR: Tor is unavailable despite outbound network access' >&2; exit 1; fi; \
				echo 'SKIP: no outbound network' >&2; exit 0; \
			fi; \
			sleep 1; \
		done; \
		case "$$state" in starting) if [ "$${REQUIRE_OVERLAY:-0}" = 1 ]; then echo "ERROR: Tor did not become healthy (status=$$state)" >&2; exit 1; fi; if docker exec "$$container_id" curl -fsS --max-time 5 https://example.com >/dev/null 2>&1; then echo "ERROR: Tor remained $$state despite outbound network access" >&2; exit 1; fi; echo 'SKIP: no outbound network' >&2 ;; \
		*) echo "ERROR: invalid Tor health response (status=$$state)" >&2; exit 1 ;; esac

test:
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@$(GO_DOCKER) sh -c 'set -eu; RUN_DIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/test-XXXXXX"); trap '\''rm -r -- "$$RUN_DIR"'\'' EXIT; mkdir -p "$$RUN_DIR/tmp" "$$RUN_DIR/generated-api"; export TMPDIR="$$RUN_DIR/tmp"; go mod download; go run ./src/swagger/cmd/generate -output "$$RUN_DIR/generated-api/openapi.json"; cmp src/swagger/openapi.json "$$RUN_DIR/generated-api/openapi.json"; go run ./src/graphql/cmd/generate -output "$$RUN_DIR/generated-api/schema.graphql"; cmp src/graphql/schema.graphql "$$RUN_DIR/generated-api/schema.graphql"; if [ -n "$(TEST_FILTER)" ]; then go test -v -run "$(TEST_FILTER)" $(TEST_PACKAGES); exit 0; fi; ./scripts/verify-licenses.sh; go vet ./...; staticcheck ./...; GOMEMLIMIT=4GiB govulncheck ./...; files=$$(gofmt -l src); if [ -n "$$files" ]; then echo "ERROR: Go files need gofmt:" >&2; echo "$$files" >&2; exit 1; fi; if ls tests/*.sh scripts/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh scripts/*.sh; shfmt -d -i 2 -ci tests/*.sh scripts/*.sh; fi; for arch in amd64 arm64; do GOOS=windows GOARCH=$$arch go test -c -o "$$RUN_DIR/runtime-windows-$$arch.test.exe" ./src/runtime; done; mkdir -p "$$RUN_DIR/data"; go test -v -cover -coverpkg=./... ./... -args -test.gocoverdir="$$RUN_DIR/data"; go tool covdata textfmt -i="$$RUN_DIR/data" -o="$$RUN_DIR/coverage.out"; if [ "$(COVERAGE_DETAIL)" = "1" ]; then go tool cover -func="$$RUN_DIR/coverage.out"; fi; COVERAGE=$$(go tool cover -func="$$RUN_DIR/coverage.out" | awk '\''/^total:/ { gsub(/%/, "", $$3); print $$3 }'\''); echo "Coverage: $$COVERAGE%"; if ! awk -v coverage="$$COVERAGE" '\''BEGIN { exit !(coverage >= 60) }'\''; then echo "ERROR: Coverage is $$COVERAGE%, must be >= 60%" >&2; exit 1; fi; echo "Tests complete - Coverage: $$COVERAGE% (>= 60% required)"'
	@if [ -z "$(TEST_FILTER)" ]; then ./tests/run_tests.sh; fi

clean:
	@for directory in $(BINDIR) $(RELDIR); do if [ -d "$$directory" ]; then rm -r -- "$$directory"; fi; done

license-report:
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(PROJECT_TMP_DIR)/runs
	@$(GO_DOCKER) sh -c 'set -eu; go mod download; go-licenses report ./src/... > "$(PROJECT_TMP_DIR)/runs/licenses.csv"'
	@echo "Dependency license report: $(PROJECT_TMP_DIR)/runs/licenses.csv"

help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms to $(BINDIR)/"
	@echo "  test     Lints, vulnerability scan, unit tests with coverage, and binary checks"
	@echo "           Run ./tests/e2e.sh separately for the on-demand browser suite"
	@echo "  release  Production binaries, source archive, and checksums to $(RELDIR)/"
	@echo "  docker   Build the host-platform container image (no push)"
	@echo "  license-report  Write shipped Go dependency license metadata outside the checkout"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     List the targets"
