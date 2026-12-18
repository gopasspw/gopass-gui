PKGS               := $(shell go list ./...)
GOFILES            := $(shell find . -name vendor -prune -o -type f -name '*.go' -print)
GOFILES_BUILD      := $(shell find . -type f -name '*.go' -not -name '*_test.go')
GOPASS_GUI_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOPASS_GUI_COMMIT  := $(shell git rev-parse --short=8 HEAD 2>/dev/null || echo none)
GOPASS_GUI_OUTPUT  ?= gopass-gui
# Support reproducible builds by embedding date according to SOURCE_DATE_EPOCH if present.
DATE               := $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" '+%FT%T%z' 2>/dev/null || date -u '+%FT%T%z')
LDFLAGS            := -s -w -X main.version=$(GOPASS_GUI_VERSION) -X main.commit=$(GOPASS_GUI_COMMIT) -X main.date=$(DATE)
BUILDFLAGS         := -trimpath -ldflags="$(LDFLAGS)"
TESTFLAGS          ?=
# Fyne requires CGo for native OpenGL / platform windowing backends.
GO                 ?= GO111MODULE=on CGO_ENABLED=1 go
export GO111MODULE=on

all: sysinfo build
build: $(GOPASS_GUI_OUTPUT)
gha-linux: sysinfo licensecheck build test
gha-osx: sysinfo build test
gha-windows: sysinfo build test-win

sysinfo:
	@echo ">> SYSTEM INFORMATION"
	@echo "     PLATFORM   : $(shell uname -a)"
	@echo "     PWD        : $(shell pwd)"
	@echo "     GO         : $(shell $(GO) version)"
	@echo "     GIT        : $(shell git version)"

clean:
	@echo ">> CLEAN"
	@$(GO) clean -i ./...
	@rm -f $(GOPASS_GUI_OUTPUT) $(GOPASS_GUI_OUTPUT).exe
	@rm -f coverage.out coverage-all.out coverage-all.html
	@rm -f *.test
	@rm -rf dist/

$(GOPASS_GUI_OUTPUT): $(GOFILES_BUILD)
	@echo ">> BUILD, version = $(GOPASS_GUI_VERSION)/$(GOPASS_GUI_COMMIT), output = $@"
	@$(GO) build -o $@ $(BUILDFLAGS) ./cmd/gopass-gui

test:
	@echo ">> TEST (race detector on)"
	@$(GO) test -race $(TESTFLAGS) $(PKGS)

test-win:
	@echo ">> TEST (windows)"
	@$(GO) test $(TESTFLAGS) $(PKGS)

fmt:
	@echo ">> FMT"
	@gofumpt -w $(GOFILES)
	@$(GO) mod tidy

licensecheck:
	@echo ">> LICENSE CHECK"
	@which license-lint > /dev/null 2>&1 || $(GO) install istio.io/tools/cmd/license-lint@v0.0.0-20241014150928-6fcf05738f1d
	@license-lint --config .license-lint.yml

codequality: licensecheck
	@echo ">> CODE QUALITY"
	@echo "     GOLANGCI-LINT"
	@which golangci-lint > /dev/null 2>&1 || $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.1
	@golangci-lint run --max-issues-per-linter 0 --max-same-issues 0
	@echo "     GOVULNCHECK"
	@which govulncheck > /dev/null 2>&1 || $(GO) install golang.org/x/vuln/cmd/govulncheck@v1.10.0
	@govulncheck ./...

.PHONY: all build clean codequality fmt gha-linux gha-osx gha-windows licensecheck sysinfo test test-win
