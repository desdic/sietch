# syntax=docker/dockerfile:1

# Arch Linux with git and Claude Code. Like arch.Dockerfile, but with the tools
# Claude uses to look around in a project. Add what your project needs, such as
# a compiler or linter, to the list of packages.

FROM archlinux:base AS install
RUN sed -i '/^\[options\]/a NoExtract = usr/include/* usr/lib/*.a' /etc/pacman.conf
RUN --mount=type=cache,target=/var/cache/pacman/pkg,sharing=locked \
    mkdir -p /rootfs/var/lib/pacman && \
    pacman --root /rootfs --cachedir /var/cache/pacman/pkg --noconfirm --disable-sandbox -Sy \
    bash \
    coreutils \
    diffutils \
    filesystem \
    findutils \
    gawk \
    git \
    glibc \
    grep \
    less \
    procps-ng \
    ripgrep \
    sed
RUN find /rootfs -xdev -type f -perm /6000 -exec chmod a-s {} + && \
    rm -rf /rootfs/var/lib/pacman /rootfs/var/log/pacman.log && \
    ln -s ../usr/lib/os-release /rootfs/etc/os-release
RUN echo 'claude:*:1000:1000:Claude:/tmp:/usr/bin/bash' >> /rootfs/etc/passwd && \
    echo 'claude:*:1000:' >> /rootfs/etc/group

# The checksum is in manifest.json, next to the linux-x64 directory.
FROM scratch AS claude
ARG CLAUDE_VERSION=2.1.358
ARG CLAUDE_SHA256=b4867406bbf4053e627d466a46dde08b509962e4f0cd240deefc08ed440617d5
ADD --checksum=sha256:${CLAUDE_SHA256} --chmod=755 \
    https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}/linux-x64/claude /claude

FROM scratch
COPY --link --from=install /rootfs /
COPY --link --from=claude /claude /usr/bin/claude
COPY --link --chmod=755 claude/start /usr/bin/start-claude
