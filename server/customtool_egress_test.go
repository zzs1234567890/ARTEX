package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// customToolEgressServer builds a minimal Server with a live (unstarted) traffic
// instance so the custom http tool's in-process egress deny check can be tested
// without the MITM proxy or a real LLM.
func customToolEgressServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic.SetEgressDeny(true, "deny.example.com, 10.0.0.0/8")
	return &Server{m: m} // runHTTPTool only touches s.m
}

func TestRunHTTPToolEgressDeny(t *testing.T) {
	s := customToolEgressServer(t)

	cases := []struct {
		name string
		url  string
	}{
		{"exact host", "http://deny.example.com/api?key=x"},
		{"literal IP in CIDR", "http://10.1.2.3/exfil"},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(httpExec{Method: "GET", URL: c.url})
		res, _ := s.runHTTPTool(context.Background(), raw, nil, nil)
		out := res.Flatten()
		if !res.IsError || !strings.Contains(out, "egress deny") {
			t.Fatalf("%s: expected egress deny error, got is_error=%v output=%q", c.name, res.IsError, out)
		}
	}

	// Clean host passes the gate and simply fails to connect (no listener);
	// the point is the error is a network error, not the deny message.
	raw, _ := json.Marshal(httpExec{Method: "GET", URL: "http://clean.example.com/", TimeoutMs: 1500})
	res, _ := s.runHTTPTool(context.Background(), raw, nil, nil)
	if strings.Contains(res.Flatten(), "egress deny") {
		t.Fatalf("clean host must not be deny-blocked, got: %s", res.Flatten())
	}
}
