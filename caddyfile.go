package caddy_certmagic_ratelimit

import (
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func init() {
	httpcaddyfile.RegisterGlobalOption("certmagic_rate_limit", parseGlobalOption)
	httpcaddyfile.RegisterGlobalOption("certmagic_combine_www", parseCombineWWWOption)
}

// parseCombineWWWOption enables the certmagic_combine_www app from the global
// options block. The option takes no arguments:
//
//	certmagic_combine_www
func parseCombineWWWOption(d *caddyfile.Dispenser, _ any) (any, error) {
	d.Next() // consume option name

	if d.NextArg() || d.NextBlock(0) {
		return nil, d.ArgErr()
	}

	return httpcaddyfile.App{
		Name:  "certmagic_combine_www",
		Value: caddyconfig.JSON(CombineWWW{}, nil),
	}, nil
}

// parseGlobalOption sets up the certmagic_rate_limit app from the global options block:
//
//	certmagic_rate_limit {
//	    events <count>
//	    window <duration>
//	}
func parseGlobalOption(d *caddyfile.Dispenser, _ any) (any, error) {
	r := new(RateLimit)
	if err := r.UnmarshalCaddyfile(d); err != nil {
		return nil, err
	}

	return httpcaddyfile.App{
		Name:  "certmagic_rate_limit",
		Value: caddyconfig.JSON(r, nil),
	}, nil
}

func (r *RateLimit) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume option name

	if d.NextArg() {
		return d.ArgErr()
	}

	for d.NextBlock(0) {
		switch d.Val() {
		case "events":
			if !d.NextArg() {
				return d.ArgErr()
			}
			if r.Events != nil {
				return d.Err("events already specified")
			}
			n, err := strconv.Atoi(d.Val())
			if err != nil {
				return d.Errf("invalid events %q: %v", d.Val(), err)
			}
			if n < 0 {
				return d.Errf("events must not be negative, got %d", n)
			}
			r.Events = &n
			if d.NextArg() {
				return d.ArgErr()
			}

		case "window":
			if !d.NextArg() {
				return d.ArgErr()
			}
			if r.Window != nil {
				return d.Err("window already specified")
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("invalid window %q: %v", d.Val(), err)
			}
			if dur < 0 {
				return d.Errf("window must not be negative, got %s", d.Val())
			}
			window := caddy.Duration(dur)
			r.Window = &window
			if d.NextArg() {
				return d.ArgErr()
			}

		default:
			return d.Errf("unrecognized subdirective %q", d.Val())
		}
	}

	return nil
}

var _ caddyfile.Unmarshaler = (*RateLimit)(nil)
