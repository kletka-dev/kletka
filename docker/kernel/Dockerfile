ARG BUILD_IMAGE=debian:trixie-slim
FROM ${BUILD_IMAGE} AS build

ARG KERNEL_VERSION=7.3.6
ARG KERNEL_SRC_URL=

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential bc bison flex perl gawk cpio diffutils \
      libelf-dev libssl-dev tar xz-utils curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

RUN series="${KERNEL_VERSION%%.*}" \
    && if [ -n "$KERNEL_SRC_URL" ]; then \
         src="$KERNEL_SRC_URL"; \
       else \
         src="https://cdn.kernel.org/pub/linux/kernel/v${series}.x/linux-${KERNEL_VERSION}.tar.xz"; \
       fi \
    && curl -fL -o linux.tar.xz "$src" \
    && tar -xJf linux.tar.xz \
    && rm linux.tar.xz

COPY microvm-kernel-ci-x86_64-6.18.config /tmp/ci.config
COPY microvm-kletka.config /tmp/kletka.config

RUN cd "linux-${KERNEL_VERSION}" \
    && cp /tmp/ci.config .config \
    && scripts/kconfig/merge_config.sh -m .config /tmp/kletka.config \
    && make olddefconfig \
    && cp .config /tmp/kernel.config

RUN cd "linux-${KERNEL_VERSION}" \
    && make -j"$(nproc)" vmlinux

RUN mkdir -p /out \
    && cp "linux-${KERNEL_VERSION}/vmlinux" /out/vmlinux \
    && cp /tmp/kernel.config /out/kernel.config

FROM scratch AS export
COPY --from=build /out /
