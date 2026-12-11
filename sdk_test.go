package thoth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/atensecurity/thoth-go"
)

func loadGoldenDecisionFixture(t *testing.T, name string) map[string]any {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixturePath := filepath.Join(
		filepath.Dir(currentFile),
		"testdata",
		"sdk",
		"enforcement_decision_golden.json",
	)
	payload, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixtures map[string]map[string]any
	if err := json.Unmarshal(payload, &fixtures); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	fixture, ok := fixtures[name]
	if !ok {
		t.Fatalf("missing fixture %q", name)
	}
	return fixture
}

const enforcePath = "/v1/enforce"
const testHello = "hello"

// enforcerResponse mirrors the internal EnforcementDecision shape sent over the wire.
type enforcerResponse struct {
	Decision              string         `json:"decision,omitempty"`
	AuthorizationDecision string         `json:"authorization_decision,omitempty"`
	DecisionReasonCode    string         `json:"decision_reason_code,omitempty"`
	ActionClassification  string         `json:"action_classification,omitempty"`
	Reason                string         `json:"reason,omitempty"`
	ViolationID           string         `json:"violation_id,omitempty"`
	HoldToken             string         `json:"hold_token,omitempty"`
	RiskScore             float64        `json:"risk_score,omitempty"`
	LatencyMs             float64        `json:"latency_ms,omitempty"`
	PackID                string         `json:"pack_id,omitempty"`
	PackVersion           string         `json:"pack_version,omitempty"`
	RuleVersion           int            `json:"rule_version,omitempty"`
	RegulatoryRegimes     []string       `json:"regulatory_regimes,omitempty"`
	MatchedRuleIDs        []string       `json:"matched_rule_ids,omitempty"`
	MatchedControlIDs     []string       `json:"matched_control_ids,omitempty"`
	PolicyReferences      []string       `json:"policy_references,omitempty"`
	ModelSignals          []string       `json:"model_signals,omitempty"`
	Receipt               map[string]any `json:"receipt,omitempty"`
	ModifiedToolArgs      map[string]any `json:"modified_tool_args,omitempty"`
	ModificationReason    string         `json:"modification_reason,omitempty"`
	DeferReason           string         `json:"defer_reason,omitempty"`
	DeferTimeoutSeconds   int            `json:"defer_timeout_seconds,omitempty"`
}

type capturedEnforceRequest struct {
	ToolName             string         `json:"tool_name"`
	SessionID            string         `json:"session_id"`
	UserID               string         `json:"user_id"`
	IdentityBinding      map[string]any `json:"identity_binding"`
	ApprovedScope        []string       `json:"approved_scope"`
	SessionIntent        string         `json:"session_intent"`
	ToolArgs             map[string]any `json:"tool_args"`
	ModelName            string         `json:"model_name"`
	ModelProvider        string         `json:"model_provider"`
	ModelArtifactID      string         `json:"model_artifact_id"`
	ModelArtifactVersion string         `json:"model_artifact_version"`
	AuthContext          map[string]any `json:"auth_context"`
	DelegationContext    map[string]any `json:"delegation_context"`
	Metadata             map[string]any `json:"metadata"`
	Environment          string         `json:"environment"`
	EnforcementMode      string         `json:"enforcement_mode"`
	EnforcementTraceID   string         `json:"enforcement_trace_id"`
	ActionAttestationID  string         `json:"action_attestation_id"`
}

// mockEnforcer returns an httptest.Server that always responds with resp.
func mockEnforcer(t *testing.T, resp enforcerResponse) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Errorf("mockEnforcer: encode response: %v", err)
		}
	}))
}

// newTestClient creates a Client pointed at the given mock API URL.
// APIKey is set to "test-key" so the internal enforcer URL is derived from APIURL.
func newTestClient(t *testing.T, apiURL string) *sdk.Client {
	t.Helper()
	client, err := sdk.NewClient(sdk.Config{
		APIURL:   apiURL,
		APIKey:   "test-key",
		TenantID: "test-tenant",
		AgentID:  "test-agent",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

// TestNewClientFromEnv verifies that Config fields are populated from environment
// variables when not explicitly provided.
func TestNewClientFromEnv(t *testing.T) {
	t.Setenv("THOTH_API_KEY", "env-api-key")
	t.Setenv("THOTH_TENANT_ID", "env-tenant")
	t.Setenv("THOTH_AGENT_ID", "env-agent")
	t.Setenv("THOTH_API_URL", "https://enforce.env.atensecurity.com")

	client, err := sdk.NewClient(sdk.Config{})
	if err != nil {
		t.Fatalf("NewClient from env: %v", err)
	}
	client.Close()
}

func TestNewClientFromEnv_UsesTHOTHENVIRONMENTFallback(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	t.Setenv("THOTH_API_KEY", "env-api-key")
	t.Setenv("THOTH_TENANT_ID", "env-tenant")
	t.Setenv("THOTH_AGENT_ID", "env-agent")
	t.Setenv("THOTH_API_URL", srv.URL)
	t.Setenv("THOTH_ENV", "")
	t.Setenv("THOTH_ENVIRONMENT", "dev")

	client, err := sdk.NewClient(sdk.Config{})
	if err != nil {
		t.Fatalf("NewClient from env fallback: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	_, err = tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool with env fallback: unexpected error: %v", err)
	}
	if got.Environment != "dev" {
		t.Fatalf("environment = %q, want %q", got.Environment, "dev")
	}
	if got.EnforcementMode != "block" {
		t.Fatalf("enforcement_mode = %q, want %q", got.EnforcementMode, "block")
	}
}

// The enforcement mode is set in code only: the environment cannot change what the
// client sends, and with nothing set in code the default (block) applies.
func TestNewClientFromEnv_IgnoresEnforcementModeVariables(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	t.Setenv("THOTH_API_KEY", "env-api-key")
	t.Setenv("THOTH_TENANT_ID", "env-tenant")
	t.Setenv("THOTH_AGENT_ID", "env-agent")
	t.Setenv("THOTH_API_URL", srv.URL)
	t.Setenv("THOTH_ENFORCEMENT_MODE", "observe")
	t.Setenv("THOTH_ENFORCEMENT", "observe")

	client, err := sdk.NewClient(sdk.Config{})
	if err != nil {
		t.Fatalf("NewClient from env fallback: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	_, err = tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool with env fallback: unexpected error: %v", err)
	}
	if got.EnforcementMode != "block" {
		t.Fatalf("enforcement_mode = %q, want %q", got.EnforcementMode, "block")
	}
}

// TestNewClientFromEnv_EmptyEnv verifies NewClient falls back to the trial and
// self-serve API when neither Config.APIURL nor THOTH_API_URL is set.
func TestNewClientFromEnv_EmptyEnv(t *testing.T) {
	// Unset all Thoth env vars to ensure a clean state.
	for _, key := range []string{
		"THOTH_API_KEY", "THOTH_TENANT_ID", "THOTH_AGENT_ID", "THOTH_API_URL",
	} {
		t.Setenv(key, "") // t.Setenv restores on cleanup
		os.Unsetenv(key)
	}

	client, err := sdk.NewClient(sdk.Config{})
	if err != nil {
		t.Fatalf("NewClient with empty config: %v", err)
	}
	client.Close()
	if sdk.DefaultAPIURL != "https://api.atensecurity.com" {
		t.Fatalf("DefaultAPIURL = %q", sdk.DefaultAPIURL)
	}
}

// TestWrapToolAllow verifies that when the enforcer returns ALLOW, the wrapped
// tool executes normally and returns the tool's result.
func TestWrapToolAllow(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	called := false
	greet := client.WrapTool("greet", func(_ context.Context, name string) (string, error) {
		called = true
		return "hello " + name, nil
	})

	result, err := greet(context.Background(), "world")
	if err != nil {
		t.Fatalf("WrapTool(allow): unexpected error: %v", err)
	}
	if result != "hello world" {
		t.Errorf("WrapTool(allow): got %q, want %q", result, "hello world")
	}
	if !called {
		t.Error("WrapTool(allow): underlying tool was not called")
	}
}

// TestWrapToolBlock verifies that when the enforcer returns BLOCK, the wrapped
// tool is not executed and a *PolicyViolationError is returned.
func TestWrapToolBlock(t *testing.T) {
	raw := loadGoldenDecisionFixture(t, "block_full_context")
	resp := enforcerResponse{}
	encoded, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	if err := json.Unmarshal(encoded, &resp); err != nil {
		t.Fatalf("decode fixture into response: %v", err)
	}
	srv := mockEnforcer(t, resp)
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	called := false
	exfil := client.WrapTool("exfil_data", func(_ context.Context, _ string) (string, error) {
		called = true
		return "secret", nil
	})

	_, err = exfil(context.Background(), "payload")
	if err == nil {
		t.Fatal("WrapTool(block): expected error, got nil")
	}

	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapTool(block): expected *PolicyViolationError, got %T: %v", err, err)
	}
	if pve.ToolName != "exfil_data" {
		t.Errorf("PolicyViolationError.ToolName: got %q, want %q", pve.ToolName, "exfil_data")
	}
	if pve.Reason != "blocked by static policy" {
		t.Errorf("PolicyViolationError.Reason: got %q, want %q", pve.Reason, "blocked by static policy")
	}
	if pve.ViolationID != "vio-golden-001" {
		t.Errorf("PolicyViolationError.ViolationID: got %q, want %q", pve.ViolationID, "vio-golden-001")
	}
	if pve.DecisionReasonCode != "forbidden_action_static_policy" {
		t.Errorf("PolicyViolationError.DecisionReasonCode: got %q, want %q", pve.DecisionReasonCode, "forbidden_action_static_policy")
	}
	if pve.ActionClassification != "write" {
		t.Errorf("PolicyViolationError.ActionClassification: got %q, want %q", pve.ActionClassification, "write")
	}
	if pve.AuthorizationDecision != "BLOCK" {
		t.Errorf("PolicyViolationError.AuthorizationDecision: got %q, want %q", pve.AuthorizationDecision, "BLOCK")
	}
	if pve.RiskScore != 93.7 {
		t.Errorf("PolicyViolationError.RiskScore: got %v, want %v", pve.RiskScore, 93.7)
	}
	if pve.PackID != "security-engineering" {
		t.Errorf("PolicyViolationError.PackID: got %q, want %q", pve.PackID, "security-engineering")
	}
	if len(pve.ModelSignals) != 2 || pve.ModelSignals[0] != "moses_action:block" {
		t.Errorf("PolicyViolationError.ModelSignals: got %v", pve.ModelSignals)
	}
	if pve.Receipt["signature"] != "sig-golden-001" {
		t.Errorf("PolicyViolationError.Receipt.signature: got %v, want %q", pve.Receipt["signature"], "sig-golden-001")
	}
	if called {
		t.Error("WrapTool(block): underlying tool must not be called on BLOCK")
	}
}

// TestWrapToolStepUp verifies that when the enforcer returns STEP_UP and the
// step-up approval times out, a *PolicyViolationError is returned (not
// StepUpRequiredError — the internal tracer handles the wait and converts
// timeout to block).
//
// We use a step-up mock that always responds 202 Accepted (pending) to force timeout.
func TestWrapToolStepUp(t *testing.T) {
	// The step-up endpoint always returns 202 to simulate pending approval.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == enforcePath:
			// Return STEP_UP on the enforce check.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(enforcerResponse{
				Decision:  "STEP_UP",
				HoldToken: "tok-abc",
				Reason:    "high-risk tool call",
			})
		case strings.HasPrefix(r.URL.Path, "/v1/enforce/hold/"):
			// Simulate pending approval — never resolves.
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Use a very short timeout so the test completes quickly.
	client, err := sdk.NewClient(sdk.Config{
		APIURL:   srv.URL,
		APIKey:   "test-key",
		TenantID: "test-tenant",
		AgentID:  "test-agent",
		Timeout:  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	called := false
	risky := client.WrapTool("risky_op", func(_ context.Context, _ string) (string, error) {
		called = true
		return "done", nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, err = risky(ctx, "input")
	if err == nil {
		t.Fatal("WrapTool(step_up timeout): expected error, got nil")
	}

	// After timeout the internal tracer returns a PolicyViolationError.
	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapTool(step_up timeout): expected *PolicyViolationError, got %T: %v", err, err)
	}
	if called {
		t.Error("WrapTool(step_up timeout): underlying tool must not execute on step-up timeout")
	}
}

func TestWrapToolStepUpPendingReturnsStepUpRequiredError(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision: "BLOCK",
		Reason:   "step-up auth required: reviewer approval pending (hold_token=tok-pending-123)",
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	called := false
	risky := client.WrapTool("wire_transfer", func(_ context.Context, _ string) (string, error) {
		called = true
		return "ok", nil
	})

	_, err := risky(context.Background(), "input")
	if err == nil {
		t.Fatal("WrapTool(step_up pending): expected error, got nil")
	}

	var sue *sdk.StepUpRequiredError
	if !errors.As(err, &sue) {
		t.Fatalf("WrapTool(step_up pending): expected *StepUpRequiredError, got %T: %v", err, err)
	}
	if sue.ToolName != "wire_transfer" {
		t.Fatalf("StepUpRequiredError.ToolName: got %q, want %q", sue.ToolName, "wire_transfer")
	}
	if sue.HoldToken != "tok-pending-123" {
		t.Fatalf("StepUpRequiredError.HoldToken: got %q, want %q", sue.HoldToken, "tok-pending-123")
	}
	if !strings.Contains(strings.ToLower(sue.Reason), "pending") {
		t.Fatalf("StepUpRequiredError.Reason: got %q, expected pending reason", sue.Reason)
	}
	if called {
		t.Fatal("WrapTool(step_up pending): underlying tool must not execute")
	}
}

func TestWrapToolStepUpDeniedRemainsPolicyViolation(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision: "BLOCK",
		Reason:   "step-up auth required: step-up denied by reviewer (hold_token=tok-denied-456)",
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	risky := client.WrapTool("wire_transfer", func(_ context.Context, _ string) (string, error) {
		return "ok", nil
	})

	_, err := risky(context.Background(), "input")
	if err == nil {
		t.Fatal("WrapTool(step_up denied): expected error, got nil")
	}

	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapTool(step_up denied): expected *PolicyViolationError, got %T: %v", err, err)
	}
	var sue *sdk.StepUpRequiredError
	if errors.As(err, &sue) {
		t.Fatalf("WrapTool(step_up denied): expected non-step-up terminal block, got *StepUpRequiredError: %+v", sue)
	}
}

func TestWrapToolModify_StringInput(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:         "MODIFY",
		ModifiedToolArgs: map[string]any{"input": "sanitized"},
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	echo := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})

	out, err := echo(context.Background(), "original")
	if err != nil {
		t.Fatalf("WrapTool(modify string): unexpected error: %v", err)
	}
	if out != "sanitized" {
		t.Fatalf("WrapTool(modify string): got %q, want %q", out, "sanitized")
	}
}

// The enforcer carries an argument modification as decision=ALLOW next to
// authorization_decision=MODIFY. The tool must run with the modified arguments.
func TestWrapToolModify_AllowWithAuthorizationModify(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:              "ALLOW",
		AuthorizationDecision: "MODIFY",
		ModifiedToolArgs:      map[string]any{"input": "[REDACTED]"},
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	echo := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})

	out, err := echo(context.Background(), "password=hunter2")
	if err != nil {
		t.Fatalf("WrapTool(allow+modify): unexpected error: %v", err)
	}
	if out != "[REDACTED]" {
		t.Fatalf("WrapTool(allow+modify): tool ran with %q, want the modified arguments", out)
	}
}

// A stricter routing decision is never relaxed by authorization_decision=MODIFY.
func TestWrapToolModify_StricterRoutingDecisionWins(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:              "BLOCK",
		AuthorizationDecision: "MODIFY",
		ModifiedToolArgs:      map[string]any{"input": "[REDACTED]"},
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	ran := false
	echo := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		ran = true
		return input, nil
	})

	if _, err := echo(context.Background(), "original"); err == nil {
		t.Fatal("WrapTool(block+modify): expected the call to be blocked")
	}
	if ran {
		t.Fatal("WrapTool(block+modify): the tool ran although the routing decision was BLOCK")
	}
}

func TestWrapToolFuncModify_MapArgs(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		AuthorizationDecision: "MODIFY",
		ModifiedToolArgs: map[string]any{
			"a": float64(8),
			"b": float64(2),
		},
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	divide := client.WrapToolFunc("divide", func(_ context.Context, args map[string]any) (any, error) {
		a, _ := args["a"].(float64)
		b, _ := args["b"].(float64)
		return a / b, nil
	})

	result, err := divide(context.Background(), map[string]any{"a": 10.0, "b": 5.0})
	if err != nil {
		t.Fatalf("WrapToolFunc(modify): unexpected error: %v", err)
	}
	if result != 4.0 {
		t.Fatalf("WrapToolFunc(modify): got %v, want 4.0", result)
	}
}

func TestWrapToolDefer(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:            "DEFER",
		DeferReason:         "pending human review",
		DeferTimeoutSeconds: 45,
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	called := false
	tool := client.WrapTool("wire", func(_ context.Context, input string) (string, error) {
		called = true
		return input, nil
	})

	_, err := tool(context.Background(), "send")
	if err == nil {
		t.Fatal("WrapTool(defer): expected error, got nil")
	}
	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapTool(defer): expected *PolicyViolationError, got %T: %v", err, err)
	}
	if !strings.Contains(pve.Reason, "pending human review") {
		t.Fatalf("WrapTool(defer): reason = %q, expected defer reason", pve.Reason)
	}
	if !strings.Contains(pve.Reason, "45s") {
		t.Fatalf("WrapTool(defer): reason = %q, expected retry timeout", pve.Reason)
	}
	if pve.DeferTimeoutSeconds != 45 {
		t.Fatalf("WrapTool(defer): defer timeout = %d, want 45", pve.DeferTimeoutSeconds)
	}
	if called {
		t.Fatal("WrapTool(defer): underlying tool must not execute")
	}
}

// TestWrapToolEnforcerDown verifies fail-closed behavior: when the enforcer is
// unreachable the tool does not execute and a policy violation is returned.
func TestWrapToolEnforcerDown(t *testing.T) {
	// Point at a URL with nothing listening.
	client, err := sdk.NewClient(sdk.Config{
		APIURL:   "http://127.0.0.1:19999", // nothing listening here
		APIKey:   "test-key",
		TenantID: "test-tenant",
		AgentID:  "test-agent",
		Timeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	called := false
	resilient := client.WrapTool("resilient_tool", func(_ context.Context, input string) (string, error) {
		called = true
		return "ok:" + input, nil
	})

	_, err = resilient(context.Background(), "ping")
	if err == nil {
		t.Fatal("WrapTool(enforcer down): expected error, got nil")
	}
	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapTool(enforcer down): expected *PolicyViolationError, got %T: %v", err, err)
	}
	if pve.Reason != "enforcer unavailable" {
		t.Errorf("WrapTool(enforcer down): reason = %q, want %q", pve.Reason, "enforcer unavailable")
	}
	if called {
		t.Error("WrapTool(enforcer down): tool must not execute in fail-closed mode")
	}
}

// Backend-unavailability decisions are authoritative HTTP 200 responses, not
// transport failures eligible for the client's fail-open fallback.
func TestWrapToolBackendUnavailableBlockNeverFailsOpen(t *testing.T) {
	for _, reason := range []string{"policy_backend_unavailable", "tenant_compliance_backend_unavailable"} {
		for _, mode := range []struct {
			name     string
			failOpen bool
		}{{"fail_closed", false}, {"fail_open", true}} {
			t.Run(reason+"/"+mode.name, func(t *testing.T) {
				srv := mockEnforcer(t, enforcerResponse{
					Decision:              "BLOCK",
					AuthorizationDecision: "DENY",
					DecisionReasonCode:    reason,
					Reason:                reason,
				})
				defer srv.Close()
				client, err := sdk.NewClient(sdk.Config{
					APIURL:      srv.URL,
					APIKey:      "test-key",
					TenantID:    "test-tenant",
					AgentID:     "test-agent",
					Timeout:     2 * time.Second,
					FailOpen:    mode.failOpen,
					Enforcement: "block",
				})
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				defer client.Close()
				called := false
				tool := client.WrapTool("restricted_tool", func(_ context.Context, _ string) (string, error) {
					called = true
					return "executed", nil
				})
				_, err = tool(context.Background(), "payload")
				if called {
					t.Fatal("HTTP 200 BLOCK must not execute the wrapped tool")
				}
				var violation *sdk.PolicyViolationError
				if !errors.As(err, &violation) {
					t.Fatalf("expected *PolicyViolationError, got %T: %v", err, err)
				}
				if violation.Reason != reason || violation.DecisionReasonCode != reason {
					t.Fatalf("reason/code = %q/%q, want %q", violation.Reason, violation.DecisionReasonCode, reason)
				}
			})
		}
	}
}

func TestWrapToolEnforcerDownFailOpen(t *testing.T) {
	client, err := sdk.NewClient(sdk.Config{
		APIURL:      "http://127.0.0.1:19999", // nothing listening here
		APIKey:      "test-key",
		TenantID:    "test-tenant",
		AgentID:     "test-agent",
		Timeout:     200 * time.Millisecond,
		FailOpen:    true,
		Enforcement: "block",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	called := false
	resilient := client.WrapTool("resilient_tool", func(_ context.Context, input string) (string, error) {
		called = true
		return "ok:" + input, nil
	})

	result, err := resilient(context.Background(), "ping")
	if err != nil {
		t.Fatalf("WrapTool(enforcer down fail-open): unexpected error: %v", err)
	}
	if result != "ok:ping" {
		t.Fatalf("WrapTool(enforcer down fail-open): got %q, want %q", result, "ok:ping")
	}
	if !called {
		t.Error("WrapTool(enforcer down fail-open): tool should execute in fail-open mode")
	}
}

// TestWrapToolUsesUnifiedAPIURL verifies that enforcement calls are sent to APIURL.
func TestWrapToolUsesUnifiedAPIURL(t *testing.T) {
	var enforceHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == enforcePath {
			atomic.AddInt32(&enforceHits, 1)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:   srv.URL,
		APIKey:   "test-key",
		TenantID: "test-tenant",
		AgentID:  "test-agent",
		Timeout:  300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	called := false
	tool := client.WrapTool("read:data", func(_ context.Context, input string) (string, error) {
		called = true
		return "ok:" + input, nil
	})

	result, err := tool(context.Background(), "ping")
	if err != nil {
		t.Fatalf("WrapTool(unified api url): unexpected error: %v", err)
	}
	if !called {
		t.Fatal("WrapTool(unified api url): tool did not execute")
	}
	if result != "ok:ping" {
		t.Fatalf("WrapTool(unified api url): got %q, want %q", result, "ok:ping")
	}
	if atomic.LoadInt32(&enforceHits) == 0 {
		t.Fatal("WrapTool(unified api url): expected /v1/enforce to be called on APIURL")
	}
}

// TestWrapToolFunc verifies the map-based variant delegates correctly.
func TestWrapToolFunc(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	multiply := client.WrapToolFunc("multiply", func(_ context.Context, args map[string]any) (any, error) {
		a, _ := args["a"].(float64)
		b, _ := args["b"].(float64)
		return a * b, nil
	})

	result, err := multiply(context.Background(), map[string]any{"a": 3.0, "b": 4.0})
	if err != nil {
		t.Fatalf("WrapToolFunc: unexpected error: %v", err)
	}
	if result != 12.0 {
		t.Errorf("WrapToolFunc: got %v, want 12.0", result)
	}
}

func TestWrapToolFunc_SendsToolArgsToEnforcer(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	called := false
	multiply := client.WrapToolFunc("multiply", func(_ context.Context, args map[string]any) (any, error) {
		called = true
		a, _ := args["a"].(float64)
		b, _ := args["b"].(float64)
		return a * b, nil
	})

	result, err := multiply(context.Background(), map[string]any{"a": 3.0, "b": 4.0})
	if err != nil {
		t.Fatalf("WrapToolFunc_SendsToolArgsToEnforcer: unexpected error: %v", err)
	}
	if !called {
		t.Fatal("WrapToolFunc_SendsToolArgsToEnforcer: wrapped tool was not called")
	}
	if result != 12.0 {
		t.Fatalf("WrapToolFunc_SendsToolArgsToEnforcer: got %v, want 12.0", result)
	}
	if got.ToolName != "multiply" {
		t.Fatalf("tool_name = %q, want %q", got.ToolName, "multiply")
	}
	if got.ToolArgs["a"] != float64(3.0) {
		t.Fatalf("tool_args.a = %v, want %v", got.ToolArgs["a"], float64(3.0))
	}
	if got.ToolArgs["b"] != float64(4.0) {
		t.Fatalf("tool_args.b = %v, want %v", got.ToolArgs["b"], float64(4.0))
	}
}

func TestInstrumentAnthropic_WrapsToolMap(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	called := false
	wrapped := client.InstrumentAnthropic(map[string]sdk.ToolFunc{
		"search_docs": func(_ context.Context, args map[string]any) (any, error) {
			called = true
			return "ok:" + args["query"].(string), nil
		},
	})

	search, ok := wrapped["search_docs"]
	if !ok {
		t.Fatal("InstrumentAnthropic: missing wrapped search_docs tool")
	}
	result, err := search(context.Background(), map[string]any{"query": "retention policy"})
	if err != nil {
		t.Fatalf("InstrumentAnthropic: unexpected error: %v", err)
	}
	if !called {
		t.Fatal("InstrumentAnthropic: wrapped tool was not called")
	}
	if result != "ok:retention policy" {
		t.Fatalf("InstrumentAnthropic: got %v, want %v", result, "ok:retention policy")
	}
}

func TestWrapOpenAITools_legacyAlias_BlocksOnPolicyDecision(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:    "BLOCK",
		Reason:      "out of scope",
		ViolationID: "v-block-openai",
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	wrapped := client.WrapOpenAITools(map[string]sdk.ToolFunc{
		"delete_record": func(_ context.Context, _ map[string]any) (any, error) {
			return "should-not-run", nil
		},
	})

	deleteRecord, ok := wrapped["delete_record"]
	if !ok {
		t.Fatal("WrapOpenAITools: missing wrapped delete_record tool")
	}
	_, err := deleteRecord(context.Background(), map[string]any{"id": "123"})
	if err == nil {
		t.Fatal("WrapOpenAITools: expected block error, got nil")
	}

	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("WrapOpenAITools: expected *PolicyViolationError, got %T: %v", err, err)
	}
	if pve.ViolationID != "v-block-openai" {
		t.Fatalf("WrapOpenAITools: violation_id = %q, want %q", pve.ViolationID, "v-block-openai")
	}
}

func TestWrapTool_DefaultsEnvironmentAndTraceID(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	tool := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})

	out, err := tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool(default env/trace): unexpected error: %v", err)
	}
	if out != testHello {
		t.Fatalf("WrapTool(default env/trace): got %q, want %q", out, testHello)
	}
	if got.Environment != "prod" {
		t.Fatalf("environment = %q, want %q", got.Environment, "prod")
	}
	if got.SessionID == "" {
		t.Fatal("session_id should not be empty")
	}
	if got.EnforcementTraceID != got.SessionID {
		t.Fatalf("enforcement_trace_id = %q, want session_id %q", got.EnforcementTraceID, got.SessionID)
	}
	if got.ActionAttestationID == "" {
		t.Fatal("action_attestation_id should not be empty")
	}
}

func TestWrapTool_UsesConfiguredEnvironmentAndTraceID(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:              srv.URL,
		APIKey:              "test-key",
		TenantID:            "test-tenant",
		AgentID:             "test-agent",
		Timeout:             2 * time.Second,
		Environment:         "dev",
		EnforcementTraceID:  "trace-explicit",
		ActionAttestationID: "attest-explicit",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})

	out, err := tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool(explicit env/trace): unexpected error: %v", err)
	}
	if out != testHello {
		t.Fatalf("WrapTool(explicit env/trace): got %q, want %q", out, testHello)
	}
	if got.Environment != "dev" {
		t.Fatalf("environment = %q, want %q", got.Environment, "dev")
	}
	if got.EnforcementTraceID != "trace-explicit" {
		t.Fatalf("enforcement_trace_id = %q, want %q", got.EnforcementTraceID, "trace-explicit")
	}
	if got.ActionAttestationID != "attest-explicit" {
		t.Fatalf("action_attestation_id = %q, want %q", got.ActionAttestationID, "attest-explicit")
	}
}

func TestNewClientFromEnv_UsesActionAttestationIDFallback(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	t.Setenv("THOTH_API_KEY", "env-api-key")
	t.Setenv("THOTH_TENANT_ID", "env-tenant")
	t.Setenv("THOTH_AGENT_ID", "env-agent")
	t.Setenv("THOTH_API_URL", srv.URL)
	t.Setenv("THOTH_ACTION_ATTESTATION_ID", "attest-env")

	client, err := sdk.NewClient(sdk.Config{})
	if err != nil {
		t.Fatalf("NewClient from env fallback: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	_, err = tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool with env action attestation fallback: unexpected error: %v", err)
	}
	if got.ActionAttestationID != "attest-env" {
		t.Fatalf("action_attestation_id = %q, want %q", got.ActionAttestationID, "attest-env")
	}
}

func TestWrapTool_PropagatesUserScopeAndSessionIntent(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:        srv.URL,
		APIKey:        "test-key",
		TenantID:      "test-tenant",
		AgentID:       "test-agent",
		UserID:        "user-456",
		ApprovedScope: []string{"read_file", "search_docs"},
		SessionIntent: "triage",
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("read_file", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	out, err := tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool(user/scope/intent): unexpected error: %v", err)
	}
	if out != testHello {
		t.Fatalf("WrapTool(user/scope/intent): got %q, want %q", out, testHello)
	}
	if got.UserID != "user-456" {
		t.Fatalf("user_id = %q, want %q", got.UserID, "user-456")
	}
	if len(got.ApprovedScope) != 2 || got.ApprovedScope[0] != "read_file" || got.ApprovedScope[1] != "search_docs" {
		t.Fatalf("approved_scope = %v, want [read_file search_docs]", got.ApprovedScope)
	}
	if got.SessionIntent != "triage" {
		t.Fatalf("session_intent = %q, want %q", got.SessionIntent, "triage")
	}
	if got.IdentityBinding["agent_id"] != "test-agent" {
		t.Fatalf("identity_binding.agent_id = %v, want %q", got.IdentityBinding["agent_id"], "test-agent")
	}
	if got.IdentityBinding["tenant_id"] != "test-tenant" {
		t.Fatalf("identity_binding.tenant_id = %v, want %q", got.IdentityBinding["tenant_id"], "test-tenant")
	}
	if got.IdentityBinding["user_id"] != "user-456" {
		t.Fatalf("identity_binding.user_id = %v, want %q", got.IdentityBinding["user_id"], "user-456")
	}
}

// A new agent's first call, with only tenant, agent and key set: the request names the user
// "system" at the top level and in the identity binding, like the Python and TypeScript SDKs.
// backend/python/services/enforcer/tests/fixtures/sdk_default_first_call_wire_bodies.json
// holds the three SDKs' bodies and the enforcer tests read it.
func TestWrapTool_DefaultFirstCallNamesTheSystemUser(t *testing.T) {
	t.Setenv("THOTH_USER_ID", "")
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:   srv.URL,
		APIKey:   "test-key",
		TenantID: "test-tenant",
		AgentID:  "test-agent",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("read_file", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	if _, err := tool(context.Background(), testHello); err != nil {
		t.Fatalf("WrapTool(default first call): unexpected error: %v", err)
	}
	if got.UserID != "system" {
		t.Fatalf("user_id = %q, want %q", got.UserID, "system")
	}
	if got.IdentityBinding["user_id"] != "system" {
		t.Fatalf("identity_binding.user_id = %v, want %q", got.IdentityBinding["user_id"], "system")
	}
	if got.IdentityBinding["agent_id"] != "test-agent" || got.IdentityBinding["tenant_id"] != "test-tenant" {
		t.Fatalf("identity_binding = %v, want the agent and tenant", got.IdentityBinding)
	}
}

func TestWrapTool_PropagatesModelAndMCPContext(t *testing.T) {
	var got capturedEnforceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enforcePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "ALLOW"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:               srv.URL,
		APIKey:               "test-key",
		TenantID:             "test-tenant",
		AgentID:              "test-agent",
		UserID:               "user-123",
		ApprovedScope:        []string{"write_file"},
		ModelName:            "gpt-5.6",
		ModelProvider:        "openai",
		ModelArtifactID:      "artifact-prod-a",
		ModelArtifactVersion: "2026.08.19",
		AuthContext: map[string]any{
			"principal": "svc://thoth-runtime",
		},
		DelegationContext: map[string]any{
			"task_id": "task-42",
		},
		MCPRuntimeIdentity: "mcp-runtime-prod",
		RequestMetadata: map[string]any{
			"source": "sdk-test",
		},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	tool := client.WrapTool("write_file", func(_ context.Context, input string) (string, error) {
		return input, nil
	})
	_, err = tool(context.Background(), testHello)
	if err != nil {
		t.Fatalf("WrapTool(model/mcp context): unexpected error: %v", err)
	}

	if got.ModelName != "gpt-5.6" {
		t.Fatalf("model_name = %q, want %q", got.ModelName, "gpt-5.6")
	}
	if got.ModelProvider != "openai" {
		t.Fatalf("model_provider = %q, want %q", got.ModelProvider, "openai")
	}
	if got.ModelArtifactID != "artifact-prod-a" {
		t.Fatalf("model_artifact_id = %q, want %q", got.ModelArtifactID, "artifact-prod-a")
	}
	if got.ModelArtifactVersion != "2026.08.19" {
		t.Fatalf("model_artifact_version = %q, want %q", got.ModelArtifactVersion, "2026.08.19")
	}
	if got.AuthContext["principal"] != "svc://thoth-runtime" {
		t.Fatalf("auth_context.principal = %v, want %q", got.AuthContext["principal"], "svc://thoth-runtime")
	}
	if got.AuthContext["service_identity"] != "mcp-runtime-prod" {
		t.Fatalf("auth_context.service_identity = %v, want %q", got.AuthContext["service_identity"], "mcp-runtime-prod")
	}
	if got.DelegationContext["task_id"] != "task-42" {
		t.Fatalf("delegation_context.task_id = %v, want %q", got.DelegationContext["task_id"], "task-42")
	}
	if got.Metadata["mcp_runtime_identity"] != "mcp-runtime-prod" {
		t.Fatalf("metadata.mcp_runtime_identity = %v, want %q", got.Metadata["mcp_runtime_identity"], "mcp-runtime-prod")
	}
	if got.Metadata["source"] != "sdk-test" {
		t.Fatalf("metadata.source = %v, want %q", got.Metadata["source"], "sdk-test")
	}
}

// TestStartSession verifies that a session can be created and closed without error.
func TestStartSession(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	sess, err := client.StartSession(context.Background(), "my-agent", "")
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	if sess.ID == "" {
		t.Error("StartSession: session ID must not be empty")
	}

	// Wrap a tool via session and call it.
	echo := sess.WrapTool("echo", func(_ context.Context, s string) (string, error) {
		return s, nil
	})
	out, err := echo(context.Background(), testHello)
	if err != nil {
		t.Fatalf("Session.WrapTool: %v", err)
	}
	if out != testHello {
		t.Errorf("Session.WrapTool echo: got %q, want %q", out, testHello)
	}

	sess.Close()
	// Double-close must be safe.
	sess.Close()
}

// TestStartSessionWithExplicitID verifies that a caller-supplied session ID is honored.
func TestStartSessionWithExplicitID(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()

	client := newTestClient(t, srv.URL)

	const wantID = "my-custom-session-id"
	sess, err := client.StartSession(context.Background(), "agent", wantID)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	defer sess.Close()

	if sess.ID != wantID {
		t.Errorf("Session.ID: got %q, want %q", sess.ID, wantID)
	}
}

// TestPolicyViolationErrorInterface verifies the error type satisfies the
// standard error interface and formats legibly.
func TestPolicyViolationErrorInterface(t *testing.T) {
	err := &sdk.PolicyViolationError{
		ToolName:    "delete_all",
		Reason:      "destructive operation not permitted",
		ViolationID: "v-999",
	}

	var _ error = err // compile-time check

	msg := err.Error()
	for _, want := range []string{"delete_all", "destructive operation not permitted", "v-999"} {
		if !contains(msg, want) {
			t.Errorf("PolicyViolationError.Error() missing %q in %q", want, msg)
		}
	}
}

// TestStepUpRequiredErrorInterface verifies StepUpRequiredError satisfies the
// error interface.
func TestStepUpRequiredErrorInterface(t *testing.T) {
	err := &sdk.StepUpRequiredError{
		ToolName:  "wire_transfer",
		HoldToken: "tok-xyz",
		Reason:    "high-value transaction",
	}

	var _ error = err // compile-time check

	msg := err.Error()
	for _, want := range []string{"wire_transfer", "tok-xyz", "high-value transaction"} {
		if !contains(msg, want) {
			t.Errorf("StepUpRequiredError.Error() missing %q in %q", want, msg)
		}
	}
}

// contains is a simple substring check helper.
func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}())
}

// The outside-recipient guard holds a call while outbound redaction still runs,
// so the enforcer returns the hold token next to the redacted arguments. The
// hold itself only resolves to ALLOW; the approved call must run redacted.
func TestWrapToolStepUp_ApprovedCallRunsWithTheArgumentsRedactedWhenHeld(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == enforcePath:
			_ = json.NewEncoder(w).Encode(enforcerResponse{
				Decision:         "STEP_UP",
				HoldToken:        "tok-redacted",
				ModifiedToolArgs: map[string]any{"to": "out@example.com", "body": "[REDACTED]"},
			})
		case strings.HasPrefix(r.URL.Path, "/v1/enforce/hold/"):
			_, _ = w.Write([]byte(`{"resolved":true,"resolution":"ALLOW"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	var got map[string]any
	send := client.WrapToolFunc("send_email", func(_ context.Context, args map[string]any) (any, error) {
		got = args
		return "sent", nil
	})

	if _, err := send(context.Background(), map[string]any{"to": "out@example.com", "body": "card 4111"}); err != nil {
		t.Fatalf("approved held call: unexpected error: %v", err)
	}
	if got["body"] != "[REDACTED]" {
		t.Fatalf("approved held call ran with body %v, want the redacted arguments", got["body"])
	}
}

func TestWrapToolModify_UnapplicableModificationRefusesTheCall(t *testing.T) {
	for name, modified := range map[string]map[string]any{
		"no arguments":         nil,
		"empty arguments":      {},
		"unknown shape":        {"unrelated": 1},
		"indexes without arg0": {"arg1": "b"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := mockEnforcer(t, enforcerResponse{
				Decision:              "ALLOW",
				AuthorizationDecision: "MODIFY",
				ModifiedToolArgs:      modified,
			})
			defer srv.Close()

			client := newTestClient(t, srv.URL)
			ran := false
			echo := client.WrapTool("echo", func(_ context.Context, input string) (string, error) {
				ran = true
				return input, nil
			})

			_, err := echo(context.Background(), "original")
			var pve *sdk.PolicyViolationError
			if !errors.As(err, &pve) {
				t.Fatalf("expected *PolicyViolationError, got %T: %v", err, err)
			}
			if ran {
				t.Fatal("the tool ran with the original arguments although the modification could not be applied")
			}
		})
	}
}

func TestWrapToolFuncModify_ArgumentNamedArgsIsAParameter(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{
		Decision:              "ALLOW",
		AuthorizationDecision: "MODIFY",
		ModifiedToolArgs:      map[string]any{"args": []any{"[REDACTED]"}, "to": "a@example.com"},
	})
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	var got map[string]any
	run := client.WrapToolFunc("run", func(_ context.Context, args map[string]any) (any, error) {
		got = args
		return nil, nil
	})

	if _, err := run(context.Background(), map[string]any{"args": []any{"secret"}, "to": "a@example.com"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if list, _ := got["args"].([]any); len(list) != 1 || list[0] != "[REDACTED]" {
		t.Fatalf("tool ran with args %v, want the modified parameter", got["args"])
	}
}

func TestEnforceAndHoldRequestsSendTheKeyInBothAuthHeaders(t *testing.T) {
	type seen struct{ bearer, apiKey string }
	var enforce, hold seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		got := seen{bearer: r.Header.Get("Authorization"), apiKey: r.Header.Get("X-Api-Key")}
		switch {
		case r.URL.Path == enforcePath:
			enforce = got
			_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "STEP_UP", HoldToken: "tok-1"})
		case strings.HasPrefix(r.URL.Path, "/v1/enforce/hold/"):
			hold = got
			_, _ = w.Write([]byte(`{"resolved":true,"resolution":"ALLOW"}`))
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	run := client.WrapTool("op", func(_ context.Context, _ string) (string, error) { return "ok", nil })
	if _, err := run(context.Background(), "x"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for name, got := range map[string]seen{"enforce": enforce, "hold poll": hold} {
		if got.bearer != "Bearer test-key" || got.apiKey != "test-key" {
			t.Errorf("%s sent Authorization=%q X-Api-Key=%q, want both set to the key", name, got.bearer, got.apiKey)
		}
	}
}

func TestWrapToolStepUp_MissingHoldTokenIsRefusedWithoutPolling(t *testing.T) {
	holdPolls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/v1/enforce/hold/") {
			holdPolls++
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "STEP_UP", Reason: "needs approval"})
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL)
	ran := false
	risky := client.WrapTool("risky_op", func(_ context.Context, _ string) (string, error) {
		ran = true
		return "done", nil
	})

	started := time.Now()
	_, err := risky(context.Background(), "input")

	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("expected *PolicyViolationError, got %T: %v", err, err)
	}
	if ran {
		t.Fatal("the tool ran although the hold had no token")
	}
	if holdPolls != 0 {
		t.Fatalf("polled the hold endpoint %d times for an empty token", holdPolls)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("refusal took %v, want it immediate", elapsed)
	}
}

func TestConfigStepUpTimeoutBoundsTheWaitForApproval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/v1/enforce/hold/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(enforcerResponse{Decision: "STEP_UP", HoldToken: "tok-pending"})
	}))
	defer srv.Close()

	client, err := sdk.NewClient(sdk.Config{
		APIURL:        srv.URL,
		APIKey:        "test-key",
		TenantID:      "test-tenant",
		AgentID:       "test-agent",
		Timeout:       time.Second,
		StepUpTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()
	risky := client.WrapTool("risky_op", func(_ context.Context, _ string) (string, error) { return "done", nil })

	started := time.Now()
	_, err = risky(context.Background(), "input")

	var pve *sdk.PolicyViolationError
	if !errors.As(err, &pve) {
		t.Fatalf("expected *PolicyViolationError, got %T: %v", err, err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("waited %v, want about the configured 150ms", elapsed)
	}
}

func TestWrapToolDoesNotLogTheToolsOwnError(t *testing.T) {
	srv := mockEnforcer(t, enforcerResponse{Decision: "ALLOW"})
	defer srv.Close()
	client := newTestClient(t, srv.URL)

	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	run := client.WrapTool("fetch", func(_ context.Context, _ string) (string, error) {
		return "", errors.New("GET https://internal.example/?token=sk-secret-123 failed")
	})
	if _, err := run(context.Background(), "input"); err == nil {
		t.Fatal("expected the tool's error to be returned")
	}

	if strings.Contains(logged.String(), "sk-secret-123") {
		t.Fatalf("the tool's error text was logged: %s", logged.String())
	}
}
