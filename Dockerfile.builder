# Reproducible builder for the x86-64 cloud_redirect.so and cloud_redirect_cli.
#
# Ubuntu 22.04 ships glibc 2.35, old enough that the resulting preload library
# loads inside the Steam runtime (building on a host with glibc >= 2.38 injects
# a GLIBC_ABI_GNU_TLS dependency the Steam runtime cannot resolve). g++-12 is
# used because json.h relies on a recursive incomplete-type container that
# gcc-11 rejects but gcc-12+ accepts.
#
# Static PIC OpenSSL + minimal libcurl are built into /opt/cr-deps64 so
# cloud_redirect.so has zero runtime dependency on host or Steam-runtime
# libcurl/libssl and exports no third-party TLS/HTTP symbols.
FROM ubuntu:22.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git perl pkg-config xz-utils \
      cmake make \
      g++-12 gcc-12 \
      libssl-dev \
 && rm -rf /var/lib/apt/lists/*

ENV CC=gcc-12 CXX=g++-12

ARG CURL_VERSION=8.11.1
RUN set -eux; \
    mkdir -p /tmp/curl-src /opt/cr-deps64/lib /opt/cr-deps64/include; \
    cp -a /usr/lib/x86_64-linux-gnu/libssl.a /usr/lib/x86_64-linux-gnu/libcrypto.a /opt/cr-deps64/lib/; \
    curl -fsSL "https://curl.se/download/curl-${CURL_VERSION}.tar.xz" \
      | tar -xJ --strip-components=1 -C /tmp/curl-src; \
    cd /tmp/curl-src; \
    CFLAGS="-O2 -fPIC -fvisibility=hidden" \
    ./configure \
      --prefix=/opt/cr-deps64 \
      --disable-shared \
      --enable-static \
      --with-pic \
      --with-openssl \
      --without-zlib \
      --without-brotli \
      --without-zstd \
      --without-libidn2 \
      --without-libpsl \
      --without-nghttp2 \
      --without-librtmp \
      --disable-ldap \
      --disable-ldaps \
      --disable-ftp \
      --disable-tftp \
      --disable-telnet \
      --disable-dict \
      --disable-smb \
      --disable-gopher \
      --disable-imap \
      --disable-pop3 \
      --disable-smtp \
      --disable-mqtt \
      --disable-rtsp \
      --disable-manual \
      --disable-docs; \
    make -j"$(nproc)" -C lib; \
    make -C lib install; \
    make -C include install; \
    rm -rf /tmp/curl-src
