SHELL=/bin/bash

image_label ?= latest
image_name ?= checkmarx/2ms:$(image_label)
image_file_name ?= checkmarx-2ms-$(image_label).tar

GREEN := $(shell printf "\033[32m")
RED := $(shell printf "\033[31m")
RESET := $(shell printf "\033[0m")

COVERAGE_REQUIRED := 55
MOCKGEN_VERSION := 0.5.2
LINTER_VERSION ?= 2.15.0
# install.sh is pinned to the commit the v$(LINTER_VERSION) tag points to, and checked against a known hash
# before it runs, so a moved tag or a changed script upstream cannot alter what gets executed.
# When bumping LINTER_VERSION, update both values below from the new release tag.
LINTER_INSTALLER_COMMIT := 25c5369a93aacb8cccea0d46e1569ca4a194564d
LINTER_INSTALLER_SHA256 := 1022ddb4d87ed252350ed03fc9677e250a4ae95cc6bcd4658c2a20a8a23d390f
LINTER_INSTALLER_URL := https://raw.githubusercontent.com/golangci/golangci-lint/$(LINTER_INSTALLER_COMMIT)/install.sh

.PHONY: lint
lint: check-linter-version
	go fmt ./...
	golangci-lint run -c ./.golangci.yml

.PHONY: get-linter
get-linter:
	@if command -v golangci-lint >/dev/null 2>&1 && \
		golangci-lint --version | grep -qE 'version $(subst .,\.,$(LINTER_VERSION))( |$$)'; then \
		echo "$(GREEN)[OK]$(RESET) golangci-lint $(LINTER_VERSION) is already installed"; \
		exit 0; \
	fi; \
	set -eu; \
	installer=$$(mktemp); \
	trap 'rm -f "$$installer"' EXIT; \
	curl --proto '=https' --tlsv1.2 -sSfL -o "$$installer" "$(LINTER_INSTALLER_URL)"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		echo "$(LINTER_INSTALLER_SHA256)  $$installer" | sha256sum -c -; \
	else \
		echo "$(LINTER_INSTALLER_SHA256)  $$installer" | shasum -a 256 -c -; \
	fi; \
	sh "$$installer" -b "$$(go env GOPATH)/bin" "v$(LINTER_VERSION)"

modtidy:
	go mod tidy
	go mod vendor

.PHONY: test
test:
	go test -race -vet all -coverprofile=cover.out.tmp ./...
	grep -v -e "_mock\.go:" -e "/mocks/" -e "/docs/" cover.out.tmp > cover.out
	go tool cover -func=cover.out
	rm cover.out.tmp

save: build
	docker save $(image_name) > $(image_file_name)

build:
	docker build -t $(image_name) .

build-local:
	GOOS=linux GOARCH=amd64 go build -buildvcs=false -ldflags="-s -w" -a -o ./2ms .

generate: check-mockgen-version
	go generate ./...

check: lint test coverage-check

.PHONY: coverage-check
coverage-check: test
	@coverage=$$(go tool cover -func=cover.out | grep '^total:' | awk '{print $$3}' | sed 's/%//g'); \
	if awk "BEGIN {exit !($$coverage < $(COVERAGE_REQUIRED))}"; then \
		echo "error: coverage ($$coverage%) must be at least $(COVERAGE_REQUIRED)%"; \
		exit 1; \
	else \
		echo "test coverage: $$coverage% (threshold: $(COVERAGE_REQUIRED)%)"; \
	fi

.PHONY: test-coverage
test-coverage: test coverage-check

## cover-report: show html report
## If you don't have the cover.out file yet, just run the tests with make test
cover-report:
	go tool cover -html=cover.out
.PHONY: coverage-check

check-mockgen-version:
	@echo "Checking mockgen version..."
	@if command -v mockgen >/dev/null 2>&1; then \
		INSTALLED_VERSION=$$(mockgen -version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'); \
		if [ "$$INSTALLED_VERSION" = "$(MOCKGEN_VERSION)" ]; then \
			echo "$(GREEN)[OK]$(RESET) mockgen version $(MOCKGEN_VERSION) is installed"; \
		else \
			echo "$(RED)[ERROR]$(RESET) Wrong mockgen version: $$INSTALLED_VERSION (required: $(MOCKGEN_VERSION))"; \
			echo "Please install the correct version using:"; \
			echo "  go install  go.uber.org/mock/mockgen@v$(MOCKGEN_VERSION)"; \
			exit 1; \
		fi; \
	else \
		echo "$(RED)[ERROR]$(RESET) mockgen is not installed"; \
		echo "Please install it using:"; \
			echo "  go install  go.uber.org/mock/mockgen@v$(MOCKGEN_VERSION)"; \
		exit 1; \
	fi

check-linter-version:
	@echo "Checking golangci-lint version..."
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "$(RED)[ERROR]$(RESET) golangci-lint is not installed"; \
		echo "Please install it using:"; \
		echo "  make get-linter"; \
		exit 1; \
	fi; \
	INSTALLED_VERSION=$$(golangci-lint --version | grep -oE 'version [0-9]+\.[0-9]+\.[0-9]+' | cut -d' ' -f2); \
	if [ "$(LINTER_VERSION)" = "latest" ]; then \
		echo "$(GREEN)[OK]$(RESET) golangci-lint $$INSTALLED_VERSION is installed (latest accepted)"; \
	else \
		if [ "$$INSTALLED_VERSION" = "$(LINTER_VERSION)" ]; then \
			echo "$(GREEN)[OK]$(RESET) golangci-lint version $(LINTER_VERSION) is installed"; \
		else \
			echo "$(RED)[ERROR]$(RESET) Wrong golangci-lint version: $$INSTALLED_VERSION (required: $(LINTER_VERSION))"; \
			echo "Please install the correct version using:"; \
			echo "  make get-linter"; \
			exit 1; \
		fi; \
	fi