# Upgrade the pinned upstream images at build time. Refuse an outdated
# mirror even when the package manager reports a successful upgrade.
FROM postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS postgres
RUN apk upgrade --no-cache \
    && apk info -e 'krb5-libs>=1.22.5-r0'

FROM nginx:1.31-alpine-slim@sha256:16e1ee2677b0d3bd86f318c5d92e53e77fd84ee60a51313f712b805367059865 AS proxy
RUN apk upgrade --no-cache \
    && apk info -e 'zlib>=1.4-r0'

FROM ollama/ollama:0.40.25@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d AS ollama
RUN apt-get update -o APT::Update::Error-Mode=any \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
        perl-base dpkg passwd login \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' perl-base)" ge 5.38.2-3.2ubuntu0.9 \
    && rm -rf /var/lib/apt/lists/*
