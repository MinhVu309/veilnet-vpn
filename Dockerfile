# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS web-builder
WORKDIR /src/web/admin
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/admin/ ./
RUN npm run build

FROM golang:1.26-bookworm AS go-builder
ARG VERSION=0.0.0-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/web/admin/dist /src/web/admin/dist
RUN rm -rf internal/admin/webui && cp -r /src/web/admin/dist internal/admin/webui
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X github.com/MinhVu309/veilnet-vpn/internal/config.Version=${VERSION}" \
    -o /out/veilnet-server ./cmd/veilnet-server && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X github.com/MinhVu309/veilnet-vpn/internal/config.Version=${VERSION}" \
    -o /out/veilnet ./cmd/veilnet

FROM debian:bookworm-slim AS runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates iproute2 nftables && \
    rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /out/veilnet-server /usr/local/bin/veilnet-server
COPY --from=go-builder /out/veilnet /usr/local/bin/veilnet
COPY server.example.yaml /etc/veilnet/server.example.yaml
RUN sed -i '/^[[:space:]]*webDir:/d' /etc/veilnet/server.example.yaml
COPY deploy/ /opt/veilnet/deploy/

RUN mkdir -p /etc/veilnet /var/lib/veilnet /run/veilnet && \
    chmod 0755 /opt/veilnet/deploy/*.sh

EXPOSE 51900/udp 8080/tcp
ENTRYPOINT ["/usr/local/bin/veilnet-server"]
CMD ["-c", "/etc/veilnet/server.yaml"]
