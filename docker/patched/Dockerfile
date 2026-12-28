# Upgrade the pinned upstream images at build time. Refuse an outdated
# mirror even when the package manager reports a successful upgrade.
FROM postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS postgres
RUN apk upgrade --no-cache \
    && apk info -e 'krb5-libs>=1.22.5-r0'

FROM nginx:1.31-alpine-slim@sha256:16e1ee2677b0d3bd86f318c5d92e53e77fd84ee60a51313f712b805367059865 AS proxy
RUN apk upgrade --no-cache \
    && apk info -e 'zlib>=1.4-r0'

FROM ollama/ollama:0.40.26@sha256:668c3d617fb5909328accbb74eb435e2fde5573a6b8227636c6d90fa0abf52b5 AS ollama
RUN apt-get update -o APT::Update::Error-Mode=any \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
        perl-base dpkg passwd login libc6 libc-bin libexpat1 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' perl-base)" ge 5.38.2-3.2ubuntu0.9 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge 2.39-0ubuntu8.14 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" ge 2.39-0ubuntu8.14 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libexpat1)" ge 2.6.1-2ubuntu0.10 \
    && rm -rf /var/lib/apt/lists/*

# Keep the signed data source used by the bundled dashboard intact.
FROM grafana/grafana:13.4.1-distroless@sha256:f7c88e29d25c4fa73c4fdce494830fa7141a7ade75d1afcb03df277590eddf4c AS grafanaplugins
FROM grafana/grafana:13.4.1-distroless-slim@sha256:abde81c094a37378d47156f47adf24136474622a7797bf5a18bf4aaf9d1b40c2 AS grafana
COPY --from=grafanaplugins /usr/share/grafana/data/plugins-bundled/prometheus/ /usr/share/grafana/data/plugins-bundled/prometheus/

# Rebuild both binaries with the fixed Go toolchain and x/net. Keep the
# matching release UI and the upstream runtime layout and entrypoint.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS prombuild
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOMAXPROCS=2
ADD --checksum=sha256:b6bb29827b35b44c6c14114111fc6a956ee9c712d84c40b2cfe7793d4119fb24 https://codeload.github.com/prometheus/prometheus/tar.gz/09044a3c117f4690a75518ae0ef591a9c7181939 /tmp/src.tgz
ADD --checksum=sha256:7ccce00ce1179e1b9efb28c82b63b6bed11b6503be9a371cb364f6be9cb84d01 https://github.com/prometheus/prometheus/releases/download/v3.17.0/prometheus-web-ui-3.17.0.tar.gz /tmp/ui.tgz
RUN tar xzf /tmp/src.tgz --strip-components=1 \
    && tar xzf /tmp/ui.tgz -C web/ui \
    && bash scripts/compress_assets.sh \
    && go mod edit -require=golang.org/x/net@v0.64.0 -require=golang.org/x/crypto@v0.60.0 \
    && printf '%s\n' \
        'golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=' \
        'golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=' \
        'golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=' \
        'golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=' >> go.sum
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -p 2 -tags netgo,builtinassets -trimpath \
        -ldflags '-s -w -X github.com/prometheus/common/version.Version=3.17.0 -X github.com/prometheus/common/version.Revision=09044a3c117f4690a75518ae0ef591a9c7181939' \
        -o /out/ ./cmd/prometheus ./cmd/promtool

FROM prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c AS prometheus
COPY --from=prombuild /out/ /bin/
