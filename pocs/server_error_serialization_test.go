package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/obot-platform/obot/pkg/api"
	gatewaytypes "github.com/obot-platform/obot/pkg/gateway/types"
	"github.com/stretchr/testify/require"
)

// TestServerWrapSerializesDebuggerErrorBody covers the last hop of the OBT-SSRF-02
// disclosure path. pkg/api/handlers hands the API layer the registration error, which
// wraps the internal endpoint's response body; the server's non-HTTP-error branch
// answers HTTP 500 with that text. This test feeds the exact error shape the handler
// returns through the real wrapper and captures the response.
func TestServerWrapSerializesDebuggerErrorBody(t *testing.T) {
	const marker = "OBT-SSRF-02-INTERNAL-BODY-9f3c7a"

	s := newAgentTestServer(t, gatewaytypes.APIKeyScopes{CanAccessSkills: true})

	err := fmt.Errorf("failed to register OAuth client: unexpected status 500: %s", marker)
	handler := s.Wrap(func(api.Context) error { return err })

	recorder := httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(http.MethodGet, "/api/skills", nil))

	require.Equal(t, http.StatusInternalServerError, recorder.Code)
	require.Equal(t, err.Error()+"\n", recorder.Body.String())
	require.Contains(t, recorder.Body.String(), marker)
}
