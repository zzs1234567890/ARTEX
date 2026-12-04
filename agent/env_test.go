package agent

import (
	"os"
	"testing"
)

func TestScrubCredentialEnv(t *testing.T) {
	// Seed all three credential vars (plus one that must survive).
	t.Setenv("ANTHROPIC_API_KEY", "sk-test-1234567890abcdef")
	t.Setenv("OPENAI_API_KEY", "sk-oai-test-1234567890")
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@127.0.0.1:5432/text1")
	t.Setenv("ARTEX_UPDATE_GITHUB_TOKEN", "ghp_keepme")

	cleared := ScrubCredentialEnv()

	if len(cleared) != 3 {
		t.Fatalf("expected 3 cleared vars, got %d: %v", len(cleared), cleared)
	}
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTEX_PG_DSN"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set after scrub", k)
		}
	}
	if v, ok := os.LookupEnv("ARTEX_UPDATE_GITHUB_TOKEN"); !ok || v != "ghp_keepme" {
		t.Errorf("ARTEX_UPDATE_GITHUB_TOKEN must survive scrub (one-click update depends on it)")
	}

	// Second call on an already-scrubbed env must be a no-op.
	if again := ScrubCredentialEnv(); len(again) != 0 {
		t.Errorf("second scrub should clear nothing, got %v", again)
	}
}
