export GOWORK := off
export GOTOOLCHAIN ?= go1.27.5
export BOT567_TEST_BIN ?= $(abspath ../567Bot/bin)
export BOT567_TEST_RELEASE := $(abspath 567release)

.PHONY: check build
check: build
	test -n "$(BOT567_TEST_BIN)"
	test -d "$(BOT567_TEST_BIN)"
	go vet -mod=readonly ./...
	go test -mod=readonly -race -count=1 -timeout=120s ./...

build:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o 567release ./cmd/567release
