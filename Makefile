.DEFAULT_GOAL := build
.PHONY: build test vet check-format check-tooling check-floor package package-host package-file verify-package verify-package-host

BIN := kandev-plugin-oidc
VERSION := $(shell awk '$$1 == "version:" {gsub(/"/, "", $$2); print $$2}' manifest.yaml)
ARCHIVE := $(BIN)-$(VERSION).tar.gz
KANDEV_TOOLING ?= $(CURDIR)/.build/kandev-tooling/apps/backend

build:
	go build -o bin/$(BIN) ./server

test:
	go test ./...
	node --test scripts/stage-candidate.test.mjs

vet:
	go vet ./...

check-format:
	@test -z "$$(gofmt -l server)" || { gofmt -l server; exit 1; }

check-tooling:
	@test "$$(git -C "$(KANDEV_TOOLING)" rev-parse HEAD)" = "$$(cat .kandev-tooling-ref)" || \
		{ echo 'Use the exact Kandev checkout pinned in .kandev-tooling-ref' >&2; exit 1; }

check-floor:
	node scripts/stage-candidate.mjs floor "$$SSO_FLOOR_RECORD" "$$SSO_FLOOR_SIGNATURE" "$$SSO_FLOOR_KEY" manifest.yaml

package package-host: check-tooling check-floor
	@set -eu; \
		stage="$$(mktemp -d)"; trap 'rm -rf "$$stage"' EXIT; \
		mkdir "$$stage/server"; cp manifest.yaml "$$stage/"; \
		if [ "$@" = package-host ]; then \
			platforms="$$(go env GOOS)-$$(go env GOARCH)"; host='-platform-only'; \
		else \
			platforms='linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64'; host=''; \
		fi; \
		for platform in $$platforms; do \
			ext=''; [ "$${platform%-*}" != windows ] || ext='.exe'; \
			CGO_ENABLED=0 GOOS="$${platform%-*}" GOARCH="$${platform#*-}" \
				go build -o "$$stage/server/plugin-$$platform$$ext" ./server; \
		done; \
		cd "$(KANDEV_TOOLING)" && go run ./cmd/plugin-pack -dir "$$stage" -out "$(CURDIR)/$(ARCHIVE)" $$host

verify-package: package
	@set -eu; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
		tar -xzf "$(ARCHIVE)" -C "$$tmp"; sh scripts/verify-package.sh "$$tmp" full

verify-package-host: package-host
	@set -eu; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
		tar -xzf "$(ARCHIVE)" -C "$$tmp"; \
		sh scripts/verify-package.sh "$$tmp" host "$$(go env GOOS)-$$(go env GOARCH)"

package-file:
	@printf '%s\n' "$(ARCHIVE)"
