# syntax=docker/dockerfile:1

# A minimal Ubuntu root filesystem: glibc, a shell and basic tools, cut from the
# official packages with chisel. No package manager and no setuid programs.
#
# Add packages by listing more slices from
# https://github.com/canonical/chisel-releases/tree/ubuntu-26.04/slices

FROM scratch AS chisel-amd64
ADD --unpack=true \
    --checksum=sha256:caa1f84ef144c3311d95ee464c1b72dd237e99055a8c58b791a5591abd42d9a1 \
    https://github.com/canonical/chisel/releases/download/v1.5.1/chisel_v1.5.1_linux_amd64.tar.gz /

FROM scratch AS chisel-arm64
ADD --unpack=true \
    --checksum=sha256:081cd2fb438f735cc79a0e6310ffe43f3a06abb312027a7e4b59afa7a2399769 \
    https://github.com/canonical/chisel/releases/download/v1.5.1/chisel_v1.5.1_linux_arm64.tar.gz /

ARG TARGETARCH
FROM chisel-${TARGETARCH} AS chisel

FROM alpine:3 AS cut
COPY --link --from=chisel /chisel /usr/local/bin/chisel
# The slice definitions include the keys that chisel checks packages against.
ADD https://github.com/canonical/chisel-releases.git#ubuntu-26.04 /release
RUN mkdir /rootfs && chisel cut --release /release --root /rootfs \
    base-files_base \
    base-files_release-info \
    base-passwd_data \
    bash_bins \
    coreutils_bins \
    dash_bins \
    grep_bins \
    libc6_config \
    libc6_libs
# A name for the user in profile.json. Without it, bash says "I have no name!".
RUN echo 'ubuntu:*:1000:1000:Ubuntu:/tmp:/usr/bin/bash' >> /rootfs/etc/passwd && \
    echo 'ubuntu:*:1000:' >> /rootfs/etc/group

FROM scratch
COPY --link --from=cut /rootfs /
