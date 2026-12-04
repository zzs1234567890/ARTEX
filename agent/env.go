package agent

import "os"

// credentialEnvVars are environment variables that carry platform credentials.
// Each is read exactly once at startup — the LLM keys via FromEnv (inside
// server.New, server.go), the PG DSN override via config.Load — and after that
// they serve no purpose. They must NOT linger in the process environment:
// norma's withEnv() seeds every worker subprocess env from os.Environ(), so an
// LLM-generated `printenv` (or any tool inheriting the environment) can read
// the LLM key / database DSN verbatim. That is the credential-exfil surface
// closed here (anti-honeypot P0 stage 2).
//
// NOTE: ARTEX_UPDATE_GITHUB_TOKEN is deliberately NOT scrubbed — selfupdate
// reads it lazily at update time and the one-click update flow depends on it.
// It remains a known residual exposure (see 反蜜罐二开规划 risk ledger).
var credentialEnvVars = []string{
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"ARTEX_PG_DSN",
}

// ScrubCredentialEnv unsets the credential-bearing environment variables from
// the current process and returns the names actually cleared (i.e. those that
// were present). Call it AFTER server.New returns — FromEnv has consumed the
// keys into the in-memory LLM config by then, so clearing is side-effect free.
// Unsetting here means no child process (worker Bash, MCP clients, custom
// tools) can inherit them, regardless of what env block norma composes.
func ScrubCredentialEnv() []string {
	var cleared []string
	for _, k := range credentialEnvVars {
		if _, ok := os.LookupEnv(k); ok {
			_ = os.Unsetenv(k)
			cleared = append(cleared, k)
		}
	}
	return cleared
}
