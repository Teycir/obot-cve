package oauth

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/obot-platform/obot/apiclient/types"
	"github.com/obot-platform/obot/pkg/api"
	handlers "github.com/obot-platform/obot/pkg/api/handlers"
	"github.com/obot-platform/obot/pkg/mcp"
	"github.com/obot-platform/obot/pkg/system"
	"github.com/stretchr/testify/require"
	v1 "github.com/obot-platform/obot/pkg/storage/apis/obot.obot.ai/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/client-go/rest"
)

// TestCgnatWorkspacePreviewOAuthURLE2E proves OBT-SSRF-02 end-to-end through the
// real Power User workspace catalog preview handlers on v0.29.1:
//
//	Power User (not Admin/Owner)
//	  -> POST /api/workspaces/{id}/entries           (editable remote entry, fixedURL http://100.64.x.y:PORT)
//	  -> POST /api/workspaces/{id}/entries/{id}/generate-tool-previews/oauth-url?dryRun=true
//	  -> CheckForMCPToolAuth -> MCP client -> 401 -> discoverOAuthMetadata
//	  -> GET http://100.64.x.y:PORT/.well-known/oauth-protected-resource/...
//	  -> listener answers 500 with a secret body
//	  -> error string (with the secret body) returned to the Power User
//
// In vulnerable mode the listener on 100.64.0.1:PORT is reached and the secret body
// appears in the API error. In hardened mode the request is refused before any
// outbound connection and the secret never appears.
func TestCgnatWorkspacePreviewOAuthURLE2E(t *testing.T) {
	mode := osGetenv("OBOT_E2E_MODE", "vulnerable")
	const (
		userUID        = "42"
		workspaceName  = "workspace1"
		entryName      = "entry1"
		secretMarker   = "OBT-SSRF-02-INTERNAL-BODY-do-not-leak-8f3c1d"
		serverCgnatIP  = "100.64.0.1"
	)

	if !cgnatBindable(t, serverCgnatIP) {
		t.Skipf("%s is not bindable on this host; run `ip addr add %s/32 dev lo` as root", serverCgnatIP, serverCgnatIP)
	}

	var (
		mu       sync.Mutex
		requests []string
	)
	ln, err := net.Listen("tcp", serverCgnatIP+":0")
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Method == http.MethodPost {
			// MCP initialize: no WWW-Authenticate header so discovery falls back to well-known URLs.
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// OAuth protected-resource metadata probe: internal 500 with a secret body.
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, secretMarker)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	mcpURL := fmt.Sprintf("http://%s/mcp", ln.Addr().String())

	storage := vmcpConsentStorage(
		&v1.PowerUserWorkspace{
			ObjectMeta: metav1.ObjectMeta{Name: workspaceName, Namespace: system.DefaultNamespace},
			Spec:       v1.PowerUserWorkspaceSpec{UserID: userUID, Role: types.RolePowerUser},
		},
		&v1.MCPServerCatalogEntry{
			ObjectMeta: metav1.ObjectMeta{Name: entryName, Namespace: system.DefaultNamespace},
			Spec: v1.MCPServerCatalogEntrySpec{
				PowerUserWorkspaceID: workspaceName,
				Editable:             true,
				Manifest: types.MCPServerCatalogEntryManifest{
					Name:        "cgnat-probe",
					Runtime:     types.RuntimeRemote,
					RemoteConfig: &types.RemoteCatalogConfig{FixedURL: mcpURL},
				},
			},
		},
	)
	gateway := vmcpConsentGateway(t)
	tokens := mcp.NewGlobalTokenStore(gateway)
	manager, err := mcp.NewSessionManager(t.Context(), false, false, tokens, nil, "http://obot.example", 8080,
		mcp.Options{
			MCPRuntimeBackend:    mcp.RuntimeBackendKubernetes,
			MCPNamespace:         "mcp",
			DisallowLocalhostMCP: true,
			DisallowPrivateIPMCP: true,
			DisallowLinkLocalMCP: true,
		}, nil,
		&rest.Config{Host: "http://kubernetes.invalid"}, storage, storage, storage, gateway, system.DefaultNamespace, nil)
	require.NoError(t, err)

	factory := NewMCPOAuthHandlerFactory("http://obot.example", manager, storage, gateway, tokens, "", false)
	h := handlers.NewMCPCatalogHandler("", "http://obot.example", mcp.RuntimeBackendKubernetes, manager, factory, gateway, nil, "", nil)

	req := httptest.NewRequest(http.MethodPost, "/api/workspaces/"+workspaceName+"/entries/"+entryName+"/generate-tool-previews/oauth-url?dryRun=true", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("workspace_id", workspaceName)
	req.SetPathValue("entry_id", entryName)
	req.SetPathValue("catalog_id", "")
	apiCtx := api.Context{
		ResponseWriter: httptest.NewRecorder(),
		Request:        req,
		Storage:        storage,
		GatewayClient:  gateway,
		User:           &user.DefaultInfo{Name: userUID, UID: userUID, Groups: []string{types.GroupAuthenticated, types.GroupPowerUser}},
	}

	err = h.GenerateToolPreviewsOAuthURL(apiCtx)

	mu.Lock()
	seen := append([]string(nil), requests...)
	mu.Unlock()
	t.Logf("mode=%s outbound requests to %s: %v", mode, ln.Addr().String(), seen)
	if err != nil {
		t.Logf("mode=%s handler error: %v", mode, err)
	}

	switch mode {
	case "vulnerable":
		require.NotEmpty(t, seen, "expected Obot to connect to the CGNAT address %s", ln.Addr().String())
		require.Error(t, err, "expected OAuth metadata discovery error to be returned")
		require.Contains(t, err.Error(), secretMarker, "expected internal response body to be leaked back to the Power User")
		b, _ := json.Marshal(map[string]any{"mode": mode, "outbound": seen, "error": err.Error()})
		t.Logf("E2E_RESULT %s", b)
	case "hardened":
		require.Error(t, err, "expected request to be refused")
		require.NotContains(t, err.Error(), secretMarker)
		require.Empty(t, seen, "expected no outbound connection to the CGNAT address")
		require.Contains(t, err.Error(), "private", "expected private-IP guard rejection")
		b, _ := json.Marshal(map[string]any{"mode": mode, "outbound": seen, "error": err.Error()})
		t.Logf("E2E_RESULT %s", b)
	default:
		t.Fatalf("unknown OBOT_E2E_MODE %q", mode)
	}
}

func cgnatBindable(t *testing.T, ip string) bool {
	t.Helper()
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func osGetenv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
