# caddy-certmagic-ratelimit

Module for caddy to allow tweaking aspects of CertMagic, certificate issuance and renewal which Caddy does not natively offer:

- [Adjust the internal rate limits](#configuration) of CertMagic.
- [Combine apex and `www` certificates](#combined-apex-and-www-certificates) obtained with on-demand TLS.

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

## Combined apex and `www` certificates

With on-demand TLS, Caddy obtains a separate certificate for `example.com` and `www.example.com`. With this feature enabled, a request for either name obtains one certificate covering both, and both names are served with it.

It is disabled by default. Enable it with the `certmagic_combine_www` global option, which takes no arguments:

```caddy
{
	certmagic_combine_www
	on_demand_tls {
		ask http://localhost:9000/allowed
	}
}

https:// {
	tls {
		on_demand
	}
}
```

The equivalent JSON config is the `certmagic_combine_www` app:

```json
{
	"apps": {
		"certmagic_combine_www": {}
	}
}
```

### Behaviour

- Only an apex domain and its `www` subdomain are combined, as determined by the [Public Suffix List](https://publicsuffix.org/) (so `example.co.uk` is an apex domain). Other subdomains are unaffected.
- The `ask` endpoint (or permission module) must allow **both** names. It is asked about the other name before it is added. If it is denied, only the requested name is used.
- Both names must be handled by the same automation policy. For example, a separate site block for `www.example.com` prevents combining.
- If the combined certificate cannot be obtained **for any reason**, such as the other name not resolving to Caddy, only the requested name is obtained. This applies to renewals too, so a pair separates if one name stops resolving, and is combined again at a later renewal once both resolve.
- Certificates which already exist are not replaced immediately. They are combined when renewed.

### Limitations

- Only on-demand TLS is affected. Certificates for names listed in site addresses are obtained as usual.
- When only one of the names resolves, every issuance and renewal makes one failed attempt first. This delays the first request for the domain and counts towards the CA's [failed validation limit](https://letsencrypt.org/docs/rate-limits/).
- The `zerossl` issuer module, which uses the ZeroSSL API, is not supported. The ACME issuer, including ZeroSSL's ACME endpoint, is.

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

Smoke test the combined apex and `www` certificates against a [Pebble](https://github.com/letsencrypt/pebble) ACME server. [`test/pebble/smoke.sh`](./test/pebble/smoke.sh) runs Pebble and Caddy using [`test/pebble/compose.yaml`](./test/pebble/compose.yaml), and requires Docker with Compose, `curl` and `openssl`:

```bash
./test/pebble/smoke.sh
```
