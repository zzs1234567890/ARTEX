package enrich

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/honeydetect"
)

// selfSignedCertPEM generates an independent self-signed cert (IsCA so it can
// also serve as a verification root) valid for 127.0.0.1.
func selfSignedCertPEM(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// startTLSServer runs an httptest server presenting exactly the given cert pair.
func startTLSServer(t *testing.T, certPEM, keyPEM []byte) *httptest.Server {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestTLSVerificationPinsMITMCA(t *testing.T) {
	// Two DIFFERENT self-signed certs (httptest's built-in pair is shared, so
	// we generate our own): "mitm" plays our recording-proxy CA, "third" plays
	// a third-party intercept.
	mitmCert, mitmKey := selfSignedCertPEM(t, "artex-mitm-ca")
	thirdCert, thirdKey := selfSignedCertPEM(t, "third-party")
	mitm := startTLSServer(t, mitmCert, mitmKey)
	third := startTLSServer(t, thirdCert, thirdKey)

	caPath := filepath.Join(t.TempDir(), "mitm-ca.pem")
	if err := os.WriteFile(caPath, mitmCert, 0o644); err != nil {
		t.Fatal(err)
	}

	var caPtr atomic.Pointer[string]
	caFile := func() string {
		if p := caPtr.Load(); p != nil {
			return *p
		}
		return ""
	}
	client := buildClient(nil, caFile)

	// Recording OFF (caFile="") → system roots only → both self-signed fail closed.
	_, err := client.Get(third.URL)
	if err == nil || !isTLSVerifyError(err) {
		t.Fatalf("untrusted self-signed must fail verification when not recording, got: %v", err)
	}

	// Recording ON (caFile pinned) → the MITM CA verifies…
	p := caPath
	caPtr.Store(&p)
	resp, err := client.Get(mitm.URL)
	if err != nil {
		t.Fatalf("pinned MITM CA must verify: %v", err)
	}
	resp.Body.Close()

	// …and a third-party cert still fails while recording.
	if _, err = client.Get(third.URL); err == nil || !isTLSVerifyError(err) {
		t.Fatalf("a third-party cert must still fail while recording, got: %v", err)
	}
}

func isTLSVerifyError(err error) bool {
	if err == nil {
		return false
	}
	// Message check first: the error chain may pass through links without Unwrap.
	if s := err.Error(); strings.Contains(s, "certificate") || strings.Contains(s, "x509") || strings.Contains(s, "验证锚") {
		return true
	}
	for e := err; e != nil; {
		if _, ok := e.(*tls.CertificateVerificationError); ok {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := e.(unwrapper)
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func TestHoneypotPatchShape(t *testing.T) {
	score, matches := honeydetect.New(filepath.Join(t.TempDir(), "signatures", "honeypot.json")).
		Detect(200, nil, "Welcome to Glastopf", "<html>glastopf sandbox</html>")
	if score <= 0 || len(matches) == 0 {
		t.Fatalf("detector must hit glastopf page: score=%.1f", score)
	}
	patch := honeypotPatch(score, matches)
	if patch == nil {
		t.Fatal("hit must produce a patch")
	}
	if patch["honeypot_score"] != score {
		t.Fatalf("honeypot_score mismatch: %v", patch["honeypot_score"])
	}
	if _, ok := patch["honeypot_evidence"]; !ok {
		t.Fatal("honeypot_evidence missing")
	}
	at, _ := patch["honeypot_at"].(string)
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		t.Fatalf("honeypot_at not RFC3339: %q", at)
	}

	// Zero score → no patch (absence of mark, consumers treat as unknown).
	if honeypotPatch(0, nil) != nil {
		t.Fatal("zero score must not produce a patch")
	}
}
