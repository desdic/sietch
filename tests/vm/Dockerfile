# syntax=docker/dockerfile:1

# Runs the sandbox tests in a virtual machine with Ubuntu's kernel, which is the
# oldest one that sietch supports. Use `make test-vm`.

FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install --yes --no-install-recommends \
    ca-certificates clang libbpf-dev libelf-dev libseccomp-dev make pkg-config rustup zlib1g-dev
RUN rustup default stable
WORKDIR /sietch
COPY Cargo.toml Cargo.lock build.rs Makefile ./
COPY src src
COPY tests tests
# Where cargo puts the tests depends on its version, so use the path it prints.
RUN --mount=type=cache,target=/root/.cargo/registry \
    cargo test --test sandbox --no-run 2>&1 | tee /build.log && \
    make test-programs && \
    cp "$(sed -n 's/.*Executable tests\/sandbox.rs (\(.*\))$/\1/p' /build.log)" /sandbox-tests

FROM ubuntu:24.04 AS system
RUN apt-get update && apt-get install --yes --no-install-recommends \
    curl iproute2 kmod libbpf1 libelf1t64 libseccomp2 nftables procps
# Unpacked instead of installed, as that would want a boot loader.
RUN cd /tmp && \
    kernel=$(apt-cache depends linux-image-generic | grep -o 'linux-image-[0-9][^ ]*' | head -1) && \
    version=${kernel#linux-image-} && \
    apt-get download "linux-image-unsigned-$version" "linux-modules-$version" && \
    for package in *.deb; do dpkg-deb --fsys-tarfile "$package" | tar -x --keep-directory-symlink -C /; done && \
    rm ./*.deb && depmod "$version" && mv "/boot/vmlinuz-$version" /boot/vmlinuz
WORKDIR /sietch
COPY examples examples
COPY rootfs rootfs
COPY --from=build /sietch/target/debug/sietch target/debug/
COPY --from=build /sietch/target/test-programs target/test-programs
COPY --from=build /sandbox-tests /sandbox-tests
COPY --chmod=755 tests/vm/init /init

FROM ubuntu:24.04
RUN apt-get update && apt-get install --yes --no-install-recommends e2fsprogs qemu-system-x86
COPY --from=system /boot/vmlinuz /vmlinuz
RUN --mount=type=bind,from=system,target=/system mke2fs -q -t ext4 -d /system /disk.img 3G
COPY --chmod=755 tests/vm/start /start
ENTRYPOINT ["/start"]
