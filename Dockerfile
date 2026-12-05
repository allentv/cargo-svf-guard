# syntax=docker/dockerfile:1
# Hermetic analysis image: SVF (+ bundled LLVM/Z3), RUPTA, and the pinned
# Rust toolchain — everything `cargo-svf-guard check|bench|mcp` needs, with
# zero host dependencies. Build times are dominated by the SVF compile;
# layers are ordered so source edits do not rebuild SVF or RUPTA.

############################################################################
# Stage 1 — SVF at a pinned commit.
#   build.sh downloads prebuilt LLVM 22.1.0 (RTTI build) and Z3 4.15.4 and
#   compiles Release (shared libs, RTTI on, assertions on).
############################################################################
FROM ubuntu:26.04 AS svf-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        git build-essential cmake wget curl ca-certificates xz-utils unzip \
        zlib1g-dev libncurses-dev libtinfo6 libssl-dev libpcre2-dev zip \
        libzstd-dev python3-dev \
    && rm -rf /var/lib/apt/lists/*

ARG SVF_COMMIT=631f4d1352482bfc8f038351f0be3e32ed29f151
RUN git clone https://github.com/SVF-tools/SVF.git /opt/SVF \
    && git -C /opt/SVF checkout --detach "$SVF_COMMIT" \
    && rm -rf /opt/SVF/.git
WORKDIR /opt/SVF
RUN bash ./build.sh
# Fail the image build if any tool or the external-API model is missing —
# an image without extapi.bc would silently produce no leak diagnostics.
RUN test -x Release-build/bin/saber \
    && test -x Release-build/bin/wpa \
    && test -x Release-build/bin/ae \
    && test -f Release-build/lib/extapi.bc \
    && test -x llvm-22.1.0.obj/bin/llvm-link \
    && test -x llvm-22.1.0.obj/bin/llvm-dis \
    && test -x llvm-22.1.0.obj/bin/llvm-as

############################################################################
# Stage 2 — Rust toolchains, RUPTA, and the cargo-svf-guard binary.
############################################################################
FROM ubuntu:26.04 AS app-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl ca-certificates build-essential pkg-config xz-utils \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo
ENV PATH=/opt/cargo/bin:$PATH

# Host-equivalent toolchain (matches mise.toml) plus the exact nightly
# RUPTA's rust-toolchain.toml pins.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --no-modify-path --default-toolchain 1.98.1 --profile minimal \
    && rustup component add clippy rustfmt \
    && rustup toolchain install nightly-2024-02-03 --profile minimal \
        --component rust-src --component rustc-dev --component llvm-tools-preview

# RUPTA at a pinned commit; builds against its pinned nightly toolchain file.
ARG RUPTA_COMMIT=b19f187e9cbe37b5afb1103d88b663253e1f0a03
RUN git clone https://github.com/rustanlys/rupta.git /src/rupta \
    && git -C /src/rupta checkout --detach "$RUPTA_COMMIT" \
    && cd /src/rupta \
    && cargo build --release --locked \
    && install -Dm755 target/release/cargo-pta /opt/cargo/bin/cargo-pta \
    && install -Dm755 target/release/pta /opt/cargo/bin/pta \
    && cd / && rm -rf /src/rupta

WORKDIR /src/guard
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked \
    && install -Dm755 target/release/cargo-svf-guard /usr/local/bin/cargo-svf-guard \
    && rm -rf /src/guard/target

############################################################################
# Stage 3 — runtime.
############################################################################
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
# build-essential+git: target crates may have build scripts; libtinfo/zlib/
# zstd/edit2/libxml2-16: runtime deps of the bundled LLVM tools (llvm-link
# links libxml2.so.16; the package is `libxml2-16` on 26.04).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates build-essential git \
        libtinfo6 zlib1g libzstd1 libedit2 libxml2-16 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=svf-builder /opt/SVF /opt/SVF
# Upstream SVF resolves z3 through this symlink at runtime.
RUN ln -sf /opt/SVF/z3.obj/bin/libz3.so /opt/SVF/z3.obj/bin/libz3.so.4

ENV SVF_DIR=/opt/SVF \
    LLVM_DIR=/opt/SVF/llvm-22.1.0.obj \
    Z3_DIR=/opt/SVF/z3.obj \
    SVF_GUARD_LLVM_DIR=/opt/SVF/llvm-22.1.0.obj/bin \
    LD_LIBRARY_PATH=/opt/SVF/Release-build/lib:/opt/SVF/z3.obj/bin:/opt/rustup/toolchains/nightly-2024-02-03-x86_64-unknown-linux-gnu/lib \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo
ENV PATH=/opt/cargo/bin:/opt/SVF/Release-build/bin:/opt/SVF/llvm-22.1.0.obj/bin:$PATH

COPY --from=app-builder /opt/rustup /opt/rustup
COPY --from=app-builder /opt/cargo /opt/cargo
COPY --from=app-builder /usr/local/bin/cargo-svf-guard /usr/local/bin/cargo-svf-guard
# Workspace sources (no target/) so `mise run e2e` can execute the
# Docker-gated integration tests inside the image itself.
COPY --from=app-builder /src/guard /src/guard

# Benchmark suite ships in the image so the E2E verification is one
# `docker run` against a bare checkout; mounts override it for user code.
COPY benchmarks ./benchmarks

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/cargo-svf-guard"]
