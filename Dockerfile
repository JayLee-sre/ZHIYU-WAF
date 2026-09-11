# Stage 1: Build frontend
FROM node:20-alpine AS frontend
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci --production=false
COPY web/ ./
# build:raw skips the obfuscation pass; the embedded bundle is plain output.
RUN npm run build:raw

# Stage 2: Build backend
FROM golang:1.25-alpine AS backend
# CGO is required by the SQLite driver.
RUN apk add --no-cache gcc musl-dev
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
# internal/dashboard/embed.go embeds this directory with `//go:embed all:dist`,
# so the frontend output must be in place before the backend compiles.
COPY --from=frontend /app/web/dist internal/dashboard/dist/
RUN CGO_ENABLED=1 go build -ldflags="-s -w" -o /zhiyu-waf ./cmd/zhiyu-waf

# Stage 3: Runtime
FROM alpine:3.19
# No firewall userspace package is installed on purpose: V2 programs the kernel
# over netlink and never shells out to nft or iptables.
RUN apk add --no-cache ca-certificates tzdata
RUN adduser -D -h /opt/zhiyu-waf zhiyuwaf

WORKDIR /opt/zhiyu-waf
COPY --from=backend /zhiyu-waf bin/zhiyu-waf
COPY configs/ configs/

RUN mkdir -p data certs && chown -R zhiyuwaf:zhiyuwaf /opt/zhiyu-waf

EXPOSE 8080 9090

VOLUME ["/opt/zhiyu-waf/data"]

# Unprivileged by default: application-layer filtering needs no capabilities, and
# the firewall reports "degraded" rather than failing when it cannot reach the
# kernel. Kernel-level nftables blocking additionally needs NET_ADMIN *and*
# access to the host netfilter namespace, so it runs as root via
# docker-compose.host.yml, which sets `user: root` and `network_mode: host`.
USER zhiyuwaf

ENTRYPOINT ["bin/zhiyu-waf"]
CMD ["-config", "configs/zhiyu-waf.yaml"]
