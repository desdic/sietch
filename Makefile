DOCKERFILE ?= examples/images/alpine.Dockerfile
IMAGE      ?= sietch-example
DEST       ?= rootfs/example

UBUNTU_IMAGE ?= sietch-ubuntu
UBUNTU_DEST  ?= rootfs/ubuntu

ARCH_IMAGE ?= sietch-arch
ARCH_DEST  ?= rootfs/arch

CLAUDE_IMAGE ?= sietch-claude
CLAUDE_DEST  ?= rootfs/claude

APACHE_IMAGE ?= sietch-apache-php
APACHE_DEST  ?= rootfs/apache-php

C_FILES       := $(wildcard src/bpf/*.c tests/programs/*.c)
TEST_ROOTFS   := rootfs/test rootfs/test-ubuntu rootfs/test-apache-php
ifeq ($(shell uname -m),x86_64)
TEST_ROOTFS   += rootfs/test-arch
endif
TEST_PROGRAMS := target/test-programs
PROGRAMS      := net race app many reach serve firewall args memory rename truncate udp replaced setid
ifeq ($(shell uname -m),x86_64)
PROGRAMS      += abi-i386 abi-x32
endif

.PHONY: all build test test-programs test-sandbox test-vm lint format format-check clean rootfs rootfs-ubuntu rootfs-arch rootfs-claude rootfs-apache-php

all: build

build:
	cargo build --release

test:
	cargo test

# Runs real containers, so it needs root, Docker and clang. Only the test binary
# itself runs under sudo.
test-programs: $(addprefix $(TEST_PROGRAMS)/,$(PROGRAMS))

test-sandbox: $(TEST_ROOTFS) test-programs
	cargo --config "target.'cfg(all())'.runner = 'sudo'" \
		test --test sandbox -- --ignored --test-threads=8

# The same tests on Ubuntu's kernel, in a virtual machine. Only needs Docker.
test-vm: $(TEST_ROOTFS)
	docker build -t sietch-test-vm -f tests/vm/Dockerfile .
	docker run --rm $(if $(wildcard /dev/kvm),--device /dev/kvm) sietch-test-vm

rootfs/test:
	$(MAKE) rootfs DOCKERFILE=examples/images/alpine.Dockerfile IMAGE=sietch-test DEST=$@

rootfs/test-ubuntu:
	$(MAKE) rootfs-ubuntu UBUNTU_IMAGE=sietch-test-ubuntu UBUNTU_DEST=$@

rootfs/test-arch:
	$(MAKE) rootfs-arch ARCH_IMAGE=sietch-test-arch ARCH_DEST=$@

rootfs/test-apache-php:
	$(MAKE) rootfs-apache-php APACHE_IMAGE=sietch-test-apache-php APACHE_DEST=$@

$(TEST_PROGRAMS)/%: tests/programs/%.c
	@mkdir -p $(@D)
	clang -O1 -w -static -pthread -o $@ $<

$(TEST_PROGRAMS)/abi-i386 $(TEST_PROGRAMS)/abi-x32: tests/programs/abi.c
	@mkdir -p $(@D)
	clang -O1 -nostdlib -static $(if $(findstring i386,$@),-DI386) -o $@ $<

lint: format-check
	cargo clippy --all-targets -- -D warnings

# The style is in .clang-format.
format:
	clang-format -i $(C_FILES)

format-check:
	clang-format --dry-run --Werror $(C_FILES)

clean:
	cargo clean

# Build an image and unpack its filesystem. Never overwrites an existing DEST.
rootfs:
	@test ! -e "$(DEST)" || { echo "$(DEST) already exists; remove it first" >&2; exit 1; }
	docker build -t "$(IMAGE)" -f "$(DOCKERFILE)" "$(dir $(DOCKERFILE))"
	mkdir -p "$(DEST)"
	@set -e; id=$$(docker create "$(IMAGE)" /bin/true); \
	trap 'docker rm "$$id" >/dev/null; rm -f "$(DEST).tar"' EXIT; \
	docker export -o "$(DEST).tar" "$$id"; \
	tar -xf "$(DEST).tar" -C "$(DEST)"

rootfs-ubuntu:
	$(MAKE) rootfs DOCKERFILE=examples/images/ubuntu.Dockerfile IMAGE=$(UBUNTU_IMAGE) DEST=$(UBUNTU_DEST)

rootfs-arch:
	$(MAKE) rootfs DOCKERFILE=examples/images/arch.Dockerfile IMAGE=$(ARCH_IMAGE) DEST=$(ARCH_DEST)

rootfs-claude:
	$(MAKE) rootfs DOCKERFILE=examples/images/claude.Dockerfile IMAGE=$(CLAUDE_IMAGE) DEST=$(CLAUDE_DEST)

rootfs-apache-php:
	$(MAKE) rootfs DOCKERFILE=examples/images/apache-php.Dockerfile IMAGE=$(APACHE_IMAGE) DEST=$(APACHE_DEST)
