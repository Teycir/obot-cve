package handlers

// OBT-SSRF-02 API-handler proof. Unlike pocs/egress_proof_test.go, which calls the
// registration helper directly, this drives the real RegisterOAuthDebuggerClient
// handler through an api.Context, with the session manager configured like a
// production deployment (DisallowPrivateIPMCP=true, the default).
//
// Bind the shared address first (as root):
//
//	ip addr add 100.64.0.1/32 dev lo
//	OBOT_E2E_MODE=vulnerable go test -count=1 -v ./pkg/api/handlers -run TestE2EOAuthDebugger
//	ip addr del 100.64.0.1/32 dev lo
//
// With hardening/0001-egress-shared-address.patch applied, use OBOT_E2E_MODE=hardened:
// the same handler must refuse before connecting, and the listener must see no request.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/obot-platform/obot/apiclient/types"
	gatewayclient "github.com/obot-platform/obot/pkg/gateway/client"
	gatewaydb "github.com/obot-platform/obot/pkg/gateway/db"
	"github.com/obot-platform/obot/pkg/mcp"
	v1 "github.com/obot-platform/obot/pkg/storage/apis/obot.obot.ai/v1"
	storagescheme "github.com/obot-platform/obot/pkg/storage/scheme"
	storageServices "github.com/obot-platform/obot/pkg/storage/services"
	"github.com/obot-platform/obot/pkg/system"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const oauthDebuggerE2EMarker = "OBT-SSRF-02-INTERNAL-BODY-9f3c7a"

type capturedRequest struct {
	method      string
	path        string
	contentType string
	body        string
}

// startDebuggerSharedListener binds a controlled HTTP server to 100.64.0.1 and
// records every request it receives.
func startDebuggerSharedListener(t *testing.T, status int, body string) (addr string, requests *[]capturedRequest, mu *sync.Mutex, closeFn func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "100.64.0.1:0")
	if err != nil {
		t.Skipf("100.64.0.1 is not available on this host: %v", err)
	}

	requests = new([]capturedRequest)
	mu = new(sync.Mutex)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestBody, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		mu.Lock()
		*requests = append(*requests, capturedRequest{
			method:      r.Method,
			path:        r.URL.Path,
			contentType: r.Header.Get("Content-Type"),
			body:        string(requestBody),
		})
		mu.Unlock()

		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})}
	go func() { _ = srv.Serve(ln) }()

	return ln.Addr().String(), requests, mu, func() { _ = srv.Close() }
}

// newEgressDebuggerHarness mirrors newOAuthDebuggerRequestHarness, but builds the
// session manager the way a deployment does: private destinations are blocked.
func newEgressDebuggerHarness(t *testing.T, objects ...kclient.Object) oauthDebuggerRequestHarness {
	t.Helper()

	storageClient := clientfake.NewClientBuilder().
		WithScheme(storagescheme.Scheme).
		WithObjects(objects...).
		Build()

	services, err := storageServices.New(storageServices.Config{DSN: "sqlite://:memory:"})
	require.NoError(t, err)
	gatewayDatabase, err := gatewaydb.New(services.DB.DB, services.DB.SQLDB, true)
	require.NoError(t, err)
	require.NoError(t, gatewayDatabase.AutoMigrate())
	gwClient := gatewayclient.New(t.Context(), gatewayDatabase, storageClient, nil, nil, time.Hour, 100, 90, 90, 90, false)
	t.Cleanup(func() { require.NoError(t, gwClient.Close()) })

	manager, err := mcp.NewSessionManager(
		t.Context(),
		false,
		false,
		nil,
		nil,
		"https://obot.example.com",
		8080,
		mcp.Options{
			MCPNamespace:      "obot-mcp",
			MCPRuntimeBackend: mcp.RuntimeBackendKubernetes,
			// The production default: remote MCP egress to private addresses is off.
			DisallowPrivateIPMCP: true,
		},
		nil,
		&rest.Config{Host: "https://127.0.0.1"},
		storageClient,
		storageClient,
		storageClient,
		gwClient,
		system.DefaultNamespace,
		nil,
		nil,
		nil,
	)
	require.NoError(t, err)

	return oauthDebuggerRequestHarness{
		handler: &MCPHandler{
			mcpSessionManager: manager,
			serverURL:         "https://obot.example.com",
		},
		storage:       storageClient,
		gatewayClient: gwClient,
	}
}

// newSharedAddressDebuggerServer returns an MCP server whose discovered
// authorization-server metadata names a shared-address registration endpoint.
func newSharedAddressDebuggerServer(t *testing.T, sharedAddr string) *v1.MCPServer {
	t.Helper()

	// Stand-in for the attacker's MCP / authorization-server host. The handler
	// never connects to it here; only the registration endpoint is exercised.
	attacker := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(attacker.Close)

	server := newOAuthDebuggerTestServer(t, "ms1egress", oauthDebuggerRouteScope{}, &oauthDebuggerAuthServer{Server: attacker})
	metadata, err := json.Marshal(mcp.AuthorizationServerMetadata{
		Issuer:                 attacker.URL,
		AuthorizationEndpoint:  attacker.URL + "/authorize",
		TokenEndpoint:          attacker.URL + "/token",
		RegistrationEndpoint:   "http://" + sharedAddr + "/register",
		ResponseTypesSupported: []string{"code"},
		GrantTypesSupported:    []string{"authorization_code"},
	})
	require.NoError(t, err)
	server.Status.OAuthMetadata.AuthorizationServerMetadata = runtime.RawExtension{Raw: metadata}
	return server
}

func requireE2EMode(t *testing.T, mode string) {
	t.Helper()
	if os.Getenv("OBOT_E2E_MODE") != mode {
		t.Skipf("set OBOT_E2E_MODE=%s", mode)
	}
}

// TestE2EOAuthDebuggerSharedAddressVulnerable runs the real debugger handler. It
// asserts that the handler's outbound POST reaches the shared address and that the
// internal response body is carried back in the error the handler returns.
//
// The returned error is intentionally not a *types.ErrHTTP: the API server's final
// branch (pkg/api/server/server.go) writes such errors as HTTP 500 with err.Error(),
// which TestServerWrapSerializesDebuggerErrorBody in pkg/api/server verifies.
func TestE2EOAuthDebuggerSharedAddressVulnerable(t *testing.T) {
	requireE2EMode(t, "vulnerable")

	addr, requests, mu, closeFn := startDebuggerSharedListener(t, http.StatusInternalServerError, oauthDebuggerE2EMarker)
	defer closeFn()

	server := newSharedAddressDebuggerServer(t, addr)
	h := newEgressDebuggerHarness(t, server)

	recorder, err := h.do(t, (*MCPHandler).RegisterOAuthDebuggerClient, oauthDebuggerTestUserID, server.Name, oauthDebuggerRouteScope{}, nil)
	require.Error(t, err, "the handler must surface the registration failure")
	require.Zero(t, recorder.Body.Len(), "the handler returned an error without writing a response")

	mu.Lock()
	got := append([]capturedRequest(nil), *requests...)
	mu.Unlock()
	require.Len(t, got, 1, "the shared-address listener must receive exactly one request")

	// The POST is made by Obot; its payload is Obot's registration metadata, not
	// an arbitrary attacker-chosen body.
	require.Equal(t, http.MethodPost, got[0].method)
	require.Equal(t, "/register", got[0].path)
	require.Equal(t, "application/json", got[0].contentType)
	require.Contains(t, got[0].body, "Obot MCP OAuth Debugger")
	require.Contains(t, got[0].body, system.MCPOAuthCallbackURL("https://obot.example.com"))

	// The internal body reaches the caller through the handler's error.
	require.Contains(t, err.Error(), oauthDebuggerE2EMarker)
	require.Contains(t, err.Error(), "failed to register OAuth client")
	require.Contains(t, err.Error(), "unexpected status 500")

	// A non-ErrHTTP error is what the API layer writes as a 500 with its text.
	var httpErr *types.ErrHTTP
	require.False(t, errors.As(err, &httpErr), "the API layer only reflects non-ErrHTTP errors verbatim")

	t.Logf("handler error: %v", err)
	t.Logf("POST %s%s body: %s", addr, got[0].path, got[0].body)
}

// TestE2EOAuthDebuggerSharedAddressHardened proves the patched classifier refuses
// the same request before any connection is made.
func TestE2EOAuthDebuggerSharedAddressHardened(t *testing.T) {
	requireE2EMode(t, "hardened")

	addr, requests, mu, closeFn := startDebuggerSharedListener(t, http.StatusInternalServerError, oauthDebuggerE2EMarker)
	defer closeFn()

	server := newSharedAddressDebuggerServer(t, addr)
	h := newEgressDebuggerHarness(t, server)

	_, err := h.do(t, (*MCPHandler).RegisterOAuthDebuggerClient, oauthDebuggerTestUserID, server.Name, oauthDebuggerRouteScope{}, nil)
	require.Error(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, *requests, "the hardened classifier must not connect to a shared address")
	require.NotContains(t, err.Error(), oauthDebuggerE2EMarker)
	require.Contains(t, err.Error(), fmt.Sprintf("blocked private IP %s", strings.Split(addr, ":")[0]))

	t.Logf("refused before connecting: %v", err)
}
