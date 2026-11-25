BINARY  := lift
PKG     := github.com/leeclarkuk/Lift
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: all build ui ui-test test lint actionlint fmt tidy clean image chart e2e

all: lint test ui build

# Embeds the dashboard UI if `make ui` has built it; without it, `lift serve`
# serves only the API.
build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/lift ./cmd/kubectl-lift

# Builds the dashboard UI (web/) into internal/server/ui/dist. Needs Node.js.
ui:
	cd web && npm ci && npm run build

# Browser tests of the dashboard against bin/lift; run `make ui build` first.
ui-test:
	cd web && npx playwright test

test:
	go test -race -cover ./...

# Watches a real cluster: LIFT_E2E_KUBECONFIG and LIFT_E2E_CONTEXT pick it.
e2e:
	go test -tags e2e -run E2E -count=1 -v ./internal/cli/

# The container image, built from source with the dashboard.
image:
	docker build -t lift:dev .

chart:
	helm lint charts/lift

lint:
	golangci-lint run

# Checks .github/workflows with the image CI uses, by the same digest.
actionlint:
	docker run --rm -v "$(CURDIR):/repo:ro" -w /repo \
		rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 -color

fmt:
	gofmt -s -w .

tidy:
	go mod tidy

clean:
	rm -rf bin dist web/node_modules web/test-results web/playwright-report
	find internal/server/ui/dist -mindepth 1 ! -name .gitkeep -delete
