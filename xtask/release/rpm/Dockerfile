FROM fedora:40

ARG XTASK_RELEASE_TARGET
# Match the host toolchain in release.yml for asn1-rs 0.7.2.
ARG XTASK_RELEASE_NIGHTLY=nightly-2026-12-28
ENV CARGO_HOME=/opt/cargo \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:/usr/local/zig:$PATH

RUN set -eux; \
    dnf install -y --setopt=install_weak_deps=False \
        rpm-build rpmdevtools systemd-rpm-macros \
        gcc make pkgconf-pkg-config \
        ca-certificates curl wget tar xz which util-linux \
        clang python3 cmake; \
    dnf clean all

RUN set -eux; \
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
        sh -s -- --default-toolchain "$XTASK_RELEASE_NIGHTLY" --profile minimal -y; \
    rustup target add "$XTASK_RELEASE_TARGET"; \
    wget -q https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz; \
    tar -xf zig-x86_64-linux-0.16.0.tar.xz; \
    mv zig-x86_64-linux-0.16.0 /usr/local/zig; \
    ln -s /usr/local/zig/zig /usr/local/bin/zig; \
    rm zig-x86_64-linux-0.16.0.tar.xz; \
    cargo install --locked cargo-zigbuild; \
    chmod -R a+rX /opt/cargo /opt/rustup

COPY xtask/release/rpm/package.sh /opt/genmeta-release/package
RUN chmod +x /opt/genmeta-release/package
