# Release binaries end up in dist/.
#
#   make build                 native release build
#   make musl                  static x86_64 linux musl binary (needs musl-gcc, or use `make musl-docker`)
#   make musl-macos            static x86_64 linux musl binary cross-built on macOS (clang + rust-lld, no docker)
#   make musl-docker         static x86_64 linux musl binary built inside an amd64 alpine container
#   make amd64                 all amd64 targets this host can build (linux-gnu, linux-musl, darwin)
#   make image                 scratch docker image with the musl binary
#
# FEATURES=bundled-roots       compile in Mozilla roots (recommended for musl in minimal containers)

BIN       := ppcurl
VERSION   := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
FEATURES  ?=
CARGO_FEATURES := $(if $(FEATURES),--features $(FEATURES),)
DIST      := dist

.PHONY: build test musl musl-macos musl-docker linux-gnu darwin-amd64 amd64 image clean

build:
	cargo build --release $(CARGO_FEATURES)

test:
	cargo test

$(DIST):
	mkdir -p $(DIST)

define package
	cp target/$(1)/release/$(BIN) $(DIST)/$(BIN)-$(VERSION)-$(1)
	cd $(DIST) && shasum -a 256 $(BIN)-$(VERSION)-$(1) > $(BIN)-$(VERSION)-$(1).sha256
endef

musl: | $(DIST)
	rustup target add x86_64-unknown-linux-musl
	CC_x86_64_unknown_linux_musl=$${CC_x86_64_unknown_linux_musl:-musl-gcc} \
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=$${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-musl-gcc} \
	cargo build --release --locked --target x86_64-unknown-linux-musl $(CARGO_FEATURES)
	$(call package,x86_64-unknown-linux-musl)

# ring's C/asm is freestanding, so Apple clang can build it for x86_64 linux; rustc links
# with its bundled musl crt/libc via rust-lld. llvm-ar comes from `rustup component add llvm-tools`.
musl-macos: | $(DIST)
	rustup target add x86_64-unknown-linux-musl
	rustup component add llvm-tools
	CC_x86_64_unknown_linux_musl=clang \
	CFLAGS_x86_64_unknown_linux_musl="--target=x86_64-linux-gnu -ffreestanding -DRING_CORE_NOSTDLIBINC=1" \
	AR_x86_64_unknown_linux_musl="$$(ls $$(rustc --print sysroot)/lib/rustlib/*/bin/llvm-ar | head -1)" \
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Clink-self-contained=yes -Clinker-flavor=ld.lld" \
	cargo build --release --locked --target x86_64-unknown-linux-musl $(CARGO_FEATURES)
	$(call package,x86_64-unknown-linux-musl)

musl-docker: | $(DIST)
	docker run --rm --platform linux/amd64 -v "$(CURDIR)":/src -w /src \
	  -v ppcurl-cargo-registry:/usr/local/cargo/registry \
	  -e CARGO_TARGET_DIR=/src/target \
	  rust:1-alpine sh -c 'apk add --no-cache musl-dev >/dev/null && \
	    cargo build --release --locked --target x86_64-unknown-linux-musl $(CARGO_FEATURES)'
	$(call package,x86_64-unknown-linux-musl)

linux-gnu: | $(DIST)
	rustup target add x86_64-unknown-linux-gnu
	cargo build --release --locked --target x86_64-unknown-linux-gnu $(CARGO_FEATURES)
	$(call package,x86_64-unknown-linux-gnu)

darwin-amd64: | $(DIST)
	rustup target add x86_64-apple-darwin
	cargo build --release --locked --target x86_64-apple-darwin $(CARGO_FEATURES)
	$(call package,x86_64-apple-darwin)

ifeq ($(shell uname -s),Darwin)
amd64: darwin-amd64 musl-macos
else
amd64: linux-gnu musl
endif

image:
	docker build --platform linux/amd64 -t $(BIN):$(VERSION) .

clean:
	cargo clean
	rm -rf $(DIST)
