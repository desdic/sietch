# syntax=docker/dockerfile:1

# A small Arch Linux root filesystem: glibc, a shell and basic tools, installed
# into an empty directory. No package manager and no setuid programs. Arch only
# supports x86-64.
#
# Add packages by listing them after bash.

FROM archlinux:base AS install
# Only needed to build software. The base image leaves out documentation and
# translations already.
RUN sed -i '/^\[options\]/a NoExtract = usr/include/* usr/lib/*.a' /etc/pacman.conf
RUN --mount=type=cache,target=/var/cache/pacman/pkg,sharing=locked \
    mkdir -p /rootfs/var/lib/pacman && \
    pacman --root /rootfs --cachedir /var/cache/pacman/pkg --noconfirm --disable-sandbox -Sy \
    bash \
    coreutils \
    filesystem \
    glibc \
    grep
RUN find /rootfs -xdev -type f -perm /6000 -exec chmod a-s {} + && \
    rm -rf /rootfs/var/lib/pacman /rootfs/var/log/pacman.log && \
    ln -s ../usr/lib/os-release /rootfs/etc/os-release
# A name for the user in the profile. Without it, bash says "I have no name!".
RUN echo 'arch:*:1000:1000:Arch:/tmp:/usr/bin/bash' >> /rootfs/etc/passwd && \
    echo 'arch:*:1000:' >> /rootfs/etc/group

FROM scratch
COPY --link --from=install /rootfs /
