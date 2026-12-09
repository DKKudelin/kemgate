FROM nginx:1.30.8-trixie@sha256:755983e0e0e568e4c86297cc91485d7a6f9fb73e42d8a19cdba3eac9e8b8cfc9 AS build
ARG BUILD_JOBS=2
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gcc libc6-dev make perl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl --fail --location --retry 3 --proto '=https' --tlsv1.2 \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz \
    --output openssl.tar.gz \
    && echo '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl.tar.gz' | sha256sum -c - \
    && tar -xzf openssl.tar.gz
WORKDIR /build/openssl-3.5.10
RUN ./Configure --prefix=/opt/pqtls --libdir=lib --openssldir=/etc/ssl \
    shared no-tests \
    && make -j"${BUILD_JOBS}" > /build/openssl-build.log 2>&1 \
    && make install_sw > /build/openssl-install.log 2>&1

FROM nginx:1.30.8-trixie@sha256:755983e0e0e568e4c86297cc91485d7a6f9fb73e42d8a19cdba3eac9e8b8cfc9 AS runtime-source
RUN apt-get update \
    && apt-get purge -y curl libxml2 libxslt1.1 \
       nginx-module-image-filter nginx-module-njs nginx-module-xslt \
    && apt-get autoremove -y --purge \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/pqtls /opt/pqtls
ENV LD_LIBRARY_PATH="/opt/pqtls/lib"
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools/build_rootfs.py /build_rootfs.py
RUN python3 /build_rootfs.py /runtime-rootfs

FROM scratch
COPY --from=runtime-source /runtime-rootfs/ /
COPY LICENSE NOTICE third_party/OPENSSL-LICENSE third_party/NGINX-LICENSE /usr/share/licenses/kemgate/
ENV PATH="/opt/pqtls/bin:/usr/sbin" \
    LD_LIBRARY_PATH="/opt/pqtls/lib" \
    SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
LABEL org.opencontainers.image.title="KEMGate" \
    org.opencontainers.image.version="0.7.0" \
    org.opencontainers.image.source="https://github.com/DKKudelin/kemgate" \
    org.opencontainers.image.licenses="Apache-2.0" \
    org.opencontainers.image.description="Hybrid post-quantum TLS gateway and verification toolkit"
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["nginx"]
CMD ["-g", "daemon off;"]
