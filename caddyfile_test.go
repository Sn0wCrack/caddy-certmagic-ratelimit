package caddy_certmagic_ratelimit

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/certmagic"
)

func restoreRateLimit(t *testing.T) {
	t.Helper()
	origEvents, origWindow := certmagic.RateLimitEvents, certmagic.RateLimitEventsWindow
	t.Cleanup(func() {
		certmagic.RateLimitEvents = origEvents
		certmagic.RateLimitEventsWindow = origWindow
	})
}

func TestUnmarshalCaddyfile(t *testing.T) {
	input := `certmagic_rate_limit {
		events 5
		window 1m30s
	}`

	r := RateLimit{}
	if err := r.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if r.Events == nil || *r.Events != 5 {
		t.Errorf("expected events=5, got %v", r.Events)
	}
	if r.Window == nil || time.Duration(*r.Window) != 90*time.Second {
		t.Errorf("expected window=1m30s, got %v", r.Window)
	}
}

func TestUnmarshalCaddyfilePartial(t *testing.T) {
	input := `certmagic_rate_limit {
		window 2d
	}`

	r := RateLimit{}
	if err := r.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if r.Events != nil {
		t.Errorf("expected events to be unset, got %d", *r.Events)
	}
	if r.Window == nil || time.Duration(*r.Window) != 48*time.Hour {
		t.Errorf("expected window=48h, got %v", r.Window)
	}
}

func TestUnmarshalCaddyfileErrors(t *testing.T) {
	tests := map[string]string{
		"argument on option":   `certmagic_rate_limit 5`,
		"missing events":       "certmagic_rate_limit {\n events\n}",
		"invalid events":       "certmagic_rate_limit {\n events abc\n}",
		"negative events":      "certmagic_rate_limit {\n events -1\n}",
		"extra events arg":     "certmagic_rate_limit {\n events 5 6\n}",
		"duplicate events":     "certmagic_rate_limit {\n events 5\n events 6\n}",
		"missing window":       "certmagic_rate_limit {\n window\n}",
		"invalid window":       "certmagic_rate_limit {\n window soon\n}",
		"negative window":      "certmagic_rate_limit {\n window -1m\n}",
		"duplicate window":     "certmagic_rate_limit {\n window 1m\n window 2m\n}",
		"unknown subdirective": "certmagic_rate_limit {\n burst 5\n}",
	}

	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			r := RateLimit{}
			if err := r.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
				t.Errorf("expected error for %q", input)
			}
		})
	}
}

func TestParseGlobalOption(t *testing.T) {
	input := `certmagic_rate_limit {
		events 5
		window 1m
	}`

	val, err := parseGlobalOption(caddyfile.NewTestDispenser(input), nil)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	app, ok := val.(httpcaddyfile.App)
	if !ok {
		t.Fatalf("expected httpcaddyfile.App, got %T", val)
	}
	if app.Name != "certmagic_rate_limit" {
		t.Errorf("expected app name certmagic_rate_limit, got %q", app.Name)
	}

	expected := `{"events":5,"window":60000000000}`
	if string(app.Value) != expected {
		t.Errorf("expected app JSON %s, got %s", expected, app.Value)
	}
}

func TestProvision(t *testing.T) {
	restoreRateLimit(t)

	tests := []struct {
		name           string
		config         string
		envEvents      string
		envWindow      string
		expectedEvents int
		expectedWindow time.Duration
	}{
		{"config overrides env", `{"events":5,"window":60000000000}`, "20", "5m", 5, time.Minute},
		{"env fills unset fields", `{"events":5}`, "20", "5m", 5, 5 * time.Minute},
		{"defaults when nothing set", `{}`, "", "", defaultEvents, defaultWindow},
		{"explicit zero", `{"events":0,"window":0}`, "20", "5m", 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CERTMAGIC_RATE_LIMIT_EVENTS", tt.envEvents)
			t.Setenv("CERTMAGIC_RATE_LIMIT_WINDOW", tt.envWindow)

			r := RateLimit{}
			if err := json.Unmarshal([]byte(tt.config), &r); err != nil {
				t.Fatalf("json error: %v", err)
			}

			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()

			if err := r.Provision(ctx); err != nil {
				t.Fatalf("provision error: %v", err)
			}

			if certmagic.RateLimitEvents != tt.expectedEvents {
				t.Errorf("expected certmagic.RateLimitEvents=%d, got %d", tt.expectedEvents, certmagic.RateLimitEvents)
			}
			if certmagic.RateLimitEventsWindow != tt.expectedWindow {
				t.Errorf("expected certmagic.RateLimitEventsWindow=%s, got %s", tt.expectedWindow, certmagic.RateLimitEventsWindow)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	events := -1
	if err := (&RateLimit{Events: &events}).Validate(); err == nil {
		t.Error("expected error for negative events")
	}

	window := caddy.Duration(-time.Second)
	if err := (&RateLimit{Window: &window}).Validate(); err == nil {
		t.Error("expected error for negative window")
	}
}
