# caddy-certmagic-ratelimit

Module for caddy to allow tweaking the internal rate limits of CertMagic.

`CERTMAGIC_RATE_LIMIT_EVENTS` is the number of certificate issuances or renewals that can occur before rate limiting.

`CERTMAGIC_RATE_LIMIT_WINDOW` is the duration of time a certificate issuance or renewal is considered inside of the rate limit for.

## Installation

Using xcaddy:

```bash
xcaddy build --with github.com/sn0wcrack/caddy-certmagic-ratelimit
```

## Configuration

The rate limit can be configured using either the Caddyfile or environment variables.

When both are used, values set in the Caddyfile take precedence. Any value not set in the Caddyfile falls back to its environment variable, then to the default.

### Caddyfile

Add the `certmagic_rate_limit` global option:

```caddy
{
	certmagic_rate_limit {
		events 10
		window 2m
	}
}
```

| Name     | Description                                                   | Type                                                    | Default |
|----------|---------------------------------------------------------------|---------------------------------------------------------|---------|
| `events` | Number of issuances or renewals allowed within the window     | non-negative integer                                    | `50`    |
| `window` | Duration an issuance or renewal counts towards the rate limit | non-negative [duration](https://caddyserver.com/docs/conventions#durations) | `10s`   |

Invalid or negative values are rejected as a config error.

The equivalent JSON config is the `certmagic_rate_limit` app:

```json
{
	"apps": {
		"certmagic_rate_limit": {
			"events": 10,
			"window": "2m"
		}
	}
}
```

### Environment Variables

| Environment Variable          | Description                                                   | Type                                                                            | Default |
|-------------------------------|---------------------------------------------------------------|---------------------------------------------------------------------------------|---------|
| `CERTMAGIC_RATE_LIMIT_EVENTS` | Number of issuances or renewals allowed within the window     | non-negative integer                                                            | `50`    |
| `CERTMAGIC_RATE_LIMIT_WINDOW` | Duration an issuance or renewal counts towards the rate limit | non-negative [Go duration](https://pkg.go.dev/time#ParseDuration) (e.g. `1m`) | `10s`   |

Invalid or negative values are ignored and the default is used instead.

The values from the environment are logged on startup:

```
[ratelimitoverride] certmagic rate limit set to 50 events / 10s
```

When the `certmagic_rate_limit` app is configured, the final values are also logged by the `certmagic_rate_limit` logger:

```
certmagic rate limit configured {"events": 10, "window": "2m0s"}
```

### Config reloads

CertMagic creates a rate limiter for each CA and account the first time it is used, and keeps using it afterwards. Changing the rate limit and reloading the config only affects CAs and accounts that have not issued or renewed a certificate yet. Restart Caddy to apply new values everywhere.

## Development

Run the unit tests:

```bash
go test -v ./...
```

Build and run Caddy with the module using the development compose file, which sets the rate limit to 5 events per minute through the environment and uses [`test/Caddyfile`](./test/Caddyfile), which overrides it to 10 events per 2 minutes:

```bash
docker compose -f compose.dev.yaml up --build
```

The startup logs should show both overrides being applied and `http://localhost:8080` should respond with `Hello`.
