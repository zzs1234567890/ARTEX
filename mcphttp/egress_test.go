package mcphttp

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func setEgressHook(t *testing.T, fn func(host string) error) {
	t.Helper()
	old := EgressDenyCheck
	EgressDenyCheck = fn
	t.Cleanup(func() { EgressDenyCheck = old })
}

func denyHook(denied map[string]bool) func(string) error {
	return func(host string) error {
		if denied[host] {
			return fmt.Errorf("egress deny: host %q is on the platform deny list", host)
		}
		return nil
	}
}

func TestEgressDenyBlocksNew(t *testing.T) {
	setEgressHook(t, denyHook(map[string]bool{"deny.example.com": true}))

	// Denied endpoint → error before any dial (no initialize round-trip).
	_, err := New(context.Background(), "t", "http://deny.example.com/mcp", nil, false)
	if err == nil || !strings.Contains(err.Error(), "egress deny") {
		t.Fatalf("New on denied host must fail with egress deny, got: %v", err)
	}

	// Allowed endpoint passes the hook (fails later on connect, which is fine —
	// the point is the deny gate itself let it through).
	if _, err := New(context.Background(), "t", "http://allow.example.com/mcp", nil, false); err != nil &&
		strings.Contains(err.Error(), "egress deny") {
		t.Fatalf("allowed host must pass the deny gate, got: %v", err)
	}
}

func TestEgressDenyBlocksSSEEndpoint(t *testing.T) {
	setEgressHook(t, denyHook(map[string]bool{"deny.example.com": true}))

	_, err := NewSSE(context.Background(), "t", "http://deny.example.com/sse", nil, false)
	if err == nil || !strings.Contains(err.Error(), "egress deny") {
		t.Fatalf("NewSSE on denied host must fail with egress deny, got: %v", err)
	}
}

func TestEgressDenyBlocksRoundTrip(t *testing.T) {
	setEgressHook(t, denyHook(map[string]bool{"deny.example.com": true}))

	c := &Client{
		server: "t",
		url:    "http://deny.example.com/mcp",
		http:   &http.Client{Timeout: time.Second},
	}
	_, err := c.roundTrip(context.Background(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "ping"}, true)
	if err == nil || !strings.Contains(err.Error(), "egress deny") {
		t.Fatalf("roundTrip to denied host must fail with egress deny, got: %v", err)
	}

	// Legacy path: messageURL carries its own (possibly different) host.
	lc := &Client{
		server:     "t",
		url:        "http://allow.example.com/sse",
		messageURL: "http://deny.example.com/message",
		http:       &http.Client{Timeout: time.Second},
		legacySSE:  true,
		pending:    map[int]chan *rpcResponse{},
	}
	_, err = lc.roundTrip(context.Background(), rpcRequest{JSONRPC: "2.0", ID: 2, Method: "ping"}, true)
	if err == nil || !strings.Contains(err.Error(), "egress deny") {
		t.Fatalf("legacy roundTrip to denied message host must fail with egress deny, got: %v", err)
	}
}

func TestEgressDenyUnparseableURLFailsClosed(t *testing.T) {
	setEgressHook(t, denyHook(map[string]bool{}))

	// No hook → no-op.
	if _, err := New(context.Background(), "t", "http://anywhere.example.com/mcp", nil, false); err != nil &&
		strings.Contains(err.Error(), "egress") {
		t.Fatalf("nil hook must be a no-op, got: %v", err)
	}

	// Hook set + malformed URL → refused, not dialed.
	_, err := New(context.Background(), "t", "http://[::bad-url", nil, false)
	if err == nil || !strings.Contains(err.Error(), "egress check") {
		t.Fatalf("unparseable endpoint must fail closed, got: %v", err)
	}
}
