package mcp

// OBT-SSRF-02 end-to-end proof. Drop into pkg/mcp/ of obot-platform/obot and bind a
// controlled listener to an RFC 6598 address first (run the ip(8) commands as root):
//
//   ip addr add 100.64.0.1/32 dev lo
//   OBOT_E2E_MODE=vulnerable go test -count=1 -v ./pkg/mcp -run TestE2EVulnerable
//   ip addr del 100.64.0.1/32 dev lo
//
// After applying hardening/0001-egress-shared-address.patch, use OBOT_E2E_MODE=hardened
// and -run TestE2EHardenedSharedAddress; the listener must receive zero requests.

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

const e2eSecret = "OBT-SSRF-02-INTERNAL-BODY-9f3c7a"

func startSharedListener(t *testing.T, status int, body string) (addr string, hits *atomic.Int32, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "100.64.0.1:0")
	if err != nil {
		t.Skipf("100.64.0.1 is not available on this host: %v", err)
	}
	hits = new(atomic.Int32)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})}
	go srv.Serve(ln)
	return ln.Addr().String(), hits, func() { _ = srv.Close() }
}

// Discovery: the guarded client reaches the shared-space listener and its 5xx body is
// returned in the error (the controller logs this error).
func TestE2EVulnerableSharedAddress(t *testing.T) {
	if os.Getenv("OBOT_E2E_MODE") != "vulnerable" {
		t.Skip("set OBOT_E2E_MODE=vulnerable")
	}
	addr, hits, closeFn := startSharedListener(t, http.StatusInternalServerError, e2eSecret)
	defer closeFn()

	base := "http://" + addr + "/mcp"
	header := `Bearer resource_metadata="http://` + addr + `/meta"`
	_, _, err := discoverOAuthMetadata(context.Background(), strictEgressClient, base, base, header, "proof-client", "http://127.0.0.1/callback")
	if err == nil {
		t.Fatal("expected discovery to fail on the internal 500")
	}
	if hits.Load() == 0 {
		t.Fatal("shared-space listener was never reached")
	}
	if !strings.Contains(err.Error(), e2eSecret) {
		t.Fatalf("internal body not reflected in the error: %v", err)
	}
	t.Logf("CONNECTED to %s (%d hit(s)); error: %v", addr, hits.Load(), err)
}

// Registration: the debugger's DCR POST reaches the shared-space listener and its body
// is returned to the API caller (pkg/api/server/server.go:519-535).
func TestE2EVulnerableRegistration(t *testing.T) {
	if os.Getenv("OBOT_E2E_MODE") != "vulnerable" {
		t.Skip("set OBOT_E2E_MODE=vulnerable")
	}
	addr, hits, closeFn := startSharedListener(t, http.StatusInternalServerError, e2eSecret)
	defer closeFn()

	_, err := registerOAuthClient(context.Background(), strictEgressClient, "proof-client",
		AuthorizationServerMetadata{RegistrationEndpoint: "http://" + addr + "/register"}, ClientRegistrationMetadata{})
	if err == nil {
		t.Fatal("expected registration to fail on the internal 500")
	}
	if hits.Load() == 0 {
		t.Fatal("shared-space listener was never reached")
	}
	if !strings.Contains(err.Error(), e2eSecret) {
		t.Fatalf("internal body not reflected in the error: %v", err)
	}
	t.Logf("CONNECTED to %s (%d hit(s)); attacker-visible registration error: %v", addr, hits.Load(), err)
}

// Hardened tree: the identical calls are refused before any connection is made.
func TestE2EHardenedSharedAddress(t *testing.T) {
	if os.Getenv("OBOT_E2E_MODE") != "hardened" {
		t.Skip("set OBOT_E2E_MODE=hardened")
	}
	addr, hits, closeFn := startSharedListener(t, http.StatusInternalServerError, e2eSecret)
	defer closeFn()

	base := "http://" + addr + "/mcp"
	header := `Bearer resource_metadata="http://` + addr + `/meta"`
	_, _, err := discoverOAuthMetadata(context.Background(), strictEgressClient, base, base, header, "proof-client", "http://127.0.0.1/callback")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected a blocked-address error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("listener was reached despite hardening: %d hit(s)", hits.Load())
	}
	t.Logf("refused before connecting: %v", err)
}
