# Build and test environment. The HAProxy source and the build trees live
# under build/ in the bind-mounted checkout, not in the image.
FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc libc6-dev make libssl-dev libpcre2-dev zlib1g-dev \
        openssl python3 python3-pytest python3-pytest-xdist curl ca-certificates \
        procps binutils gdb libasan8 libubsan1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
