# Build the existing Dockerfile's `build` target as kemgate-openssl-build:0.7.0 first.
ARG OPENSSL_BUILD=kemgate-openssl-build:0.7.0
ARG GATEWAY_IMAGE=pq-tls:0.7.0
FROM ${GATEWAY_IMAGE} AS reference
FROM ${OPENSSL_BUILD} AS fixture
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
    meson ninja-build pkg-config opensc softhsm2 python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl --fail --location --retry 3 --proto '=https' --tlsv1.2 \
    https://github.com/openssl-projects/pkcs11-provider/releases/download/v1.3.0/pkcs11-provider-1.3.0.tar.xz \
    -o provider.tar.xz \
    && echo 'b8bbc30cfb7865603fff1dd0fb516cce90437d8ddb267e331cd89d6121960538  provider.tar.xz' | sha256sum -c - \
    && mkdir provider && tar -xJf provider.tar.xz -C provider --strip-components=1
ENV PATH="/opt/pqtls/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    LD_LIBRARY_PATH="/opt/pqtls/lib" PKG_CONFIG_PATH="/opt/pqtls/lib/pkgconfig"
RUN meson setup provider/build provider --prefix=/opt/kemgate --libdir=lib \
    && meson compile -C provider/build -j2 && meson install -C provider/build \
    && mkdir -p /opt/kemgate && cp /opt/pqtls/lib/ossl-modules/pkcs11.so /opt/kemgate/pkcs11-provider.so
COPY tools/pkcs11_rootfs.py tools/build_rootfs.py /build/
COPY --from=reference /usr/share/kemgate/runtime-files.json /build/reference-manifest.json
RUN python3 /build/pkcs11_rootfs.py /overlay

FROM ${GATEWAY_IMAGE} AS runtime
COPY --from=fixture /overlay/ /
ENV OPENSSL_CONF="/etc/kemgate/openssl.cnf" SOFTHSM2_CONF="/etc/kemgate/softhsm2.conf"
LABEL org.opencontainers.image.title="KEMGate PKCS11 engineering preview" \
    org.opencontainers.image.description="Optional pkcs11-provider 1.3.0 and SoftHSM test driver; hardware acceptance required"
