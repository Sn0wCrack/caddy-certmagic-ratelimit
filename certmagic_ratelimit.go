package caddy_certmagic_ratelimit

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

const (
	defaultEvents = 50
	defaultWindow = 10 * time.Second
)

func init() {
	applyRateLimit()
	caddy.RegisterModule(RateLimit{})
}

// RateLimit is a Caddy app that configures CertMagic's internal
// rate limit for certificate issuances and renewals.
//
// Settings that are not provided fall back to the
// CERTMAGIC_RATE_LIMIT_EVENTS and CERTMAGIC_RATE_LIMIT_WINDOW
// environment variables, then to the defaults.
type RateLimit struct {
	// Number of issuances or renewals allowed within the window.
	Events *int `json:"events,omitempty"`

	// Duration an issuance or renewal counts towards the rate limit.
	Window *caddy.Duration `json:"window,omitempty"`
}

func (RateLimit) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "certmagic_rate_limit",
		New: func() caddy.Module { return new(RateLimit) },
	}
}

// Provision applies the rate limit. This happens during provisioning rather
// than Start so it takes effect before any app begins issuing certificates.
func (r *RateLimit) Provision(ctx caddy.Context) error {
	events, window := r.resolve()
	setRateLimit(events, window)

	ctx.Logger().Info("certmagic rate limit configured",
		zap.Int("events", events),
		zap.Duration("window", window),
	)

	return nil
}

func (r *RateLimit) Validate() error {
	if r.Events != nil && *r.Events < 0 {
		return fmt.Errorf("events must not be negative, got %d", *r.Events)
	}
	if r.Window != nil && *r.Window < 0 {
		return fmt.Errorf("window must not be negative, got %s", time.Duration(*r.Window))
	}
	return nil
}

func (r *RateLimit) Start() error { return nil }

func (r *RateLimit) Stop() error { return nil }

func (r *RateLimit) resolve() (int, time.Duration) {
	events, window := rateLimitFromEnv()
	if r.Events != nil {
		events = *r.Events
	}
	if r.Window != nil {
		window = time.Duration(*r.Window)
	}
	return events, window
}

func applyRateLimit() {
	events, window := rateLimitFromEnv()
	setRateLimit(events, window)
	log.Printf("[ratelimitoverride] certmagic rate limit set to %d events / %s", events, window)
}

func setRateLimit(events int, window time.Duration) {
	certmagic.RateLimitEvents = events
	certmagic.RateLimitEventsWindow = window
}

// rateLimitFromEnv reads the rate limit settings from the environment,
// falling back to the defaults for missing, invalid or negative values.
func rateLimitFromEnv() (int, time.Duration) {
	events := defaultEvents
	window := defaultWindow

	if v := os.Getenv("CERTMAGIC_RATE_LIMIT_EVENTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			events = n
		}
	}
	if v := os.Getenv("CERTMAGIC_RATE_LIMIT_WINDOW"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			window = d
		}
	}

	return events, window
}

var (
	_ caddy.App         = (*RateLimit)(nil)
	_ caddy.Provisioner = (*RateLimit)(nil)
	_ caddy.Validator   = (*RateLimit)(nil)
)
