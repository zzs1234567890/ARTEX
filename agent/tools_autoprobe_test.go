package agent

import (
	"testing"
	"time"
)

// TestHoneypotProbeNeeded covers the auto-probe throttle decision (P1 §19
// item 1): probe only unclassified assets whose last probe is outside the
// 24h window. extra.honeypot_score presence means the detector already ran
// and classified — never re-probe; extra.last_probe (RFC3339, written by both
// the auto trigger and the manual honeyprobe API) throttles re-probes even
// when a probe finds nothing (a clean probe writes no score).
func TestHoneypotProbeNeeded(t *testing.T) {
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		extra map[string]any
		want  bool
	}{
		{"nil extra → probe", nil, true},
		{"empty extra → probe", map[string]any{}, true},
		{"already scored → skip", map[string]any{"honeypot_score": 0.9}, false},
		{"score zero still classified → skip", map[string]any{"honeypot_score": 0.0}, false},
		{"probed 1h ago → throttle", map[string]any{"last_probe": now.Add(-1 * time.Hour).UTC().Format(time.RFC3339)}, false},
		{"probed 23h ago → throttle", map[string]any{"last_probe": now.Add(-23 * time.Hour).UTC().Format(time.RFC3339)}, false},
		{"probed 25h ago → probe again", map[string]any{"last_probe": now.Add(-25 * time.Hour).UTC().Format(time.RFC3339)}, true},
		{"malformed last_probe → probe", map[string]any{"last_probe": "not-a-time"}, true},
		{"last_probe wrong type → probe", map[string]any{"last_probe": 42}, true},
		{"scored and fresh → skip (score wins)", map[string]any{
			"honeypot_score": 1.0,
			"last_probe":     now.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
		}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := honeypotProbeNeeded(tc.extra, now); got != tc.want {
				t.Fatalf("honeypotProbeNeeded(%v) = %v, want %v", tc.extra, got, tc.want)
			}
		})
	}
}
