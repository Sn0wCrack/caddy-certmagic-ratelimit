ARG CADDY_VERSION=2.11.9

FROM caddy:${CADDY_VERSION}-builder AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN xcaddy build \
    --with github.com/sn0wcrack/caddy-certmagic-ratelimit=/build

FROM caddy:${CADDY_VERSION}

COPY --from=builder /build/caddy /usr/bin/caddy

EXPOSE 80/tcp 443/tcp 443/udp 2019/tcp

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
