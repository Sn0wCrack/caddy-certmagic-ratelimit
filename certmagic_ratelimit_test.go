package caddy_certmagic_ratelimit

import (
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
)

func TestRateLimitFromEnv(t *testing.T) {
	tests := []struct {
		name           string
		events         string
		window         string
		expectedEvents int
		expectedWindow time.Duration
	}{
		{"defaults when unset", "", "", defaultEvents, defaultWindow},
		{"custom values", "5", "1m", 5, time.Minute},
		{"zero values", "0", "0s", 0, 0},
		{"compound duration", "100", "1h30m", 100, 90 * time.Minute},
		{"invalid events", "abc", "30s", defaultEvents, 30 * time.Second},
		{"negative events", "-1", "30s", defaultEvents, 30 * time.Second},
		{"invalid window", "5", "ten seconds", 5, defaultWindow},
		{"window without unit", "5", "10", 5, defaultWindow},
		{"negative window", "5", "-1m", 5, defaultWindow},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CERTMAGIC_RATE_LIMIT_EVENTS", tt.events)
			t.Setenv("CERTMAGIC_RATE_LIMIT_WINDOW", tt.window)

			events, window := rateLimitFromEnv()

			if events != tt.expectedEvents {
				t.Errorf("expected events=%d, got %d", tt.expectedEvents, events)
			}
			if window != tt.expectedWindow {
				t.Errorf("expected window=%s, got %s", tt.expectedWindow, window)
			}
		})
	}
}

func TestApplyRateLimit(t *testing.T) {
	restoreRateLimit(t)

	t.Setenv("CERTMAGIC_RATE_LIMIT_EVENTS", "7")
	t.Setenv("CERTMAGIC_RATE_LIMIT_WINDOW", "2m")

	applyRateLimit()

	if certmagic.RateLimitEvents != 7 {
		t.Errorf("expected certmagic.RateLimitEvents=7, got %d", certmagic.RateLimitEvents)
	}
	if certmagic.RateLimitEventsWindow != 2*time.Minute {
		t.Errorf("expected certmagic.RateLimitEventsWindow=2m, got %s", certmagic.RateLimitEventsWindow)
	}
}
