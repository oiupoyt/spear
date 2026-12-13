.PHONY: build run check fmt lint test test-all client-install client-build client-test client-check install-config install-apply install-status totp-setup clean

CARGO ?= cargo
NPM ?= npm
DOCKER ?=

build:
	$(CARGO) build --release --bin spear

run:
	$(CARGO) run --bin spear

fmt:
	$(CARGO) fmt --all

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets

lint: check

test:
	$(CARGO) test --workspace
	$(CARGO) test -p spear-cli --no-default-features

client-install:
	cd workshop-client && $(NPM) ci

client-build:
	cd workshop-client && $(NPM) run build

client-test:
	cd workshop-client && $(NPM) run typecheck && $(NPM) test

client-check:
	cd workshop-client && $(NPM) run check

test-all: check test client-check

install-config:
	$(CARGO) run --bin spear -- install config

install-apply:
	$(CARGO) run --bin spear -- install apply

install-status:
	$(CARGO) run --bin spear -- install status

totp-setup:
	$(CARGO) run --bin spear -- totp setup

models/ggml-base.en.bin:
	mkdir -p models
	curl -L -o models/ggml-base.en.bin https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.en.bin

clean:
	$(CARGO) clean
