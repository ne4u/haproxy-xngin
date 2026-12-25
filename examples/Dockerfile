# An image with HAProxy, both patches, the filter and AWS-LC, to run rather than
# to develop with:
#
#   docker build -f examples/Dockerfile -t haproxy-xngin .
#   docker run --rm -p 8080:8080 -v "$PWD/haproxy.cfg:/etc/haproxy/haproxy.cfg:ro" haproxy-xngin
FROM debian:13-slim AS build
ARG HAPROXY_VERSION=3.5.2
ARG HAPROXY_SHA256=c20a9f99784f39ca0f198df0220db84ce6be2c80bed7d4cd17c5401c8992b9ea
ARG AWSLC_VERSION=5.19.0
ARG AWSLC_SHA256=c11806b5b53c781916d31e1e966ba68ee76d5c3ec30e0b11fab25702736a2929
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ libc6-dev make cmake patch curl ca-certificates libpcre2-dev
WORKDIR /aws-lc
RUN curl -fsSL -o aws-lc.tar.gz "https://github.com/aws/aws-lc/archive/refs/tags/v$AWSLC_VERSION.tar.gz" \
    && echo "$AWSLC_SHA256  aws-lc.tar.gz" | sha256sum -c - \
    && tar xzf aws-lc.tar.gz --strip-components 1 \
    && cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/aws-lc \
        -DCMAKE_INSTALL_LIBDIR=lib -DDISABLE_GO=ON -DDISABLE_PERL=ON -DBUILD_TESTING=OFF \
    && make -C build -j"$(nproc)" install
WORKDIR /src
RUN curl -fsSL -o haproxy.tar.gz \
        "https://www.haproxy.org/download/${HAPROXY_VERSION%.*}/src/haproxy-$HAPROXY_VERSION.tar.gz" \
    && echo "$HAPROXY_SHA256  haproxy.tar.gz" | sha256sum -c - \
    && tar xzf haproxy.tar.gz --strip-components 1
COPY patches /patches
RUN for p in /patches/*.patch; do patch -p1 <"$p" || exit 1; done
COPY addon xngin
RUN make -j"$(nproc)" TARGET=linux-glibc USE_OPENSSL_AWSLC=1 \
        SSL_INC=/opt/aws-lc/include SSL_LIB=/opt/aws-lc/lib USE_PCRE2=1 USE_QUIC=1 EXTRA_MAKE=xngin \
    && strip haproxy

FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates libpcre2-8-0 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/lib/haproxy --create-home haproxy
COPY --from=build /src/haproxy /usr/local/sbin/haproxy
USER haproxy
STOPSIGNAL SIGUSR1
ENTRYPOINT ["haproxy"]
CMD ["-W", "-db", "-f", "/etc/haproxy/haproxy.cfg"]
