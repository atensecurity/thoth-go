package thoth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const canary = "CANARY-SECRET-VALUE-123"

type fakeEnforcer struct {
	mu       sync.Mutex
	health   int
	healthJS string
	enforce  [][]byte
	healthN  int
	// v1 is the status of GET /v1/capabilities; the default 404 is an older
	// enforcer, so the tests exercise the /health fallback unless they set it.
	v1     int
	v1JS   string
	v1N    int
	v1Hdr  http.Header
	status int
	srv    *httptest.Server
}

func newFakeEnforcer(t *testing.T, supported bool) *fakeEnforcer {
	f := &fakeEnforcer{health: 200, status: 200, v1: 404}
	if supported {
		f.healthJS = `{"status":"ok","capabilities":{"client_request_error":true}}`
	} else {
		f.healthJS = `{"status":"ok"}`
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/v1/capabilities":
			f.v1N++
			f.v1Hdr = r.Header.Clone()
			w.WriteHeader(f.v1)
			_, _ = w.Write([]byte(f.v1JS))
		case "/health":
			f.healthN++
			w.WriteHeader(f.health)
			_, _ = w.Write([]byte(f.healthJS))
		case "/v1/enforce":
			b, _ := io.ReadAll(r.Body)
			f.enforce = append(f.enforce, b)
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(`{"decision":"ALLOW","reason":"observe_mode"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEnforcer) bodies() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.enforce...)
}

func (f *fakeEnforcer) healthReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.healthN
}

func (f *fakeEnforcer) v1Reads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.v1N
}

const capTrue = `{"capabilities":{"client_request_error":true}}`

type badMarshal struct{}

func (badMarshal) MarshalJSON() ([]byte, error) { return nil, io.ErrUnexpectedEOF }

func observeCheck(args map[string]any, mode EnforcementMode) CheckRequest {
	return CheckRequest{
		ToolName: "send_email", SessionID: "s1", AgentID: "agent-1", TenantID: "t1",
		EnforcementMode: mode, ToolArgs: args, EnforcementTraceID: "trace-1",
		ActionAttestationID: "att-1", Environment: "dev",
	}
}

func TestObserveUnbuildableSendsFlaggedRequest(t *testing.T) {
	cyc := map[string]any{}
	cyc["self"] = cyc
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"nan", map[string]any{"a": canary, "v": math.NaN()}, "non_finite_number"},
		{"inf", map[string]any{"a": canary, "v": []any{math.Inf(-1)}}, "non_finite_number"},
		{"chan", map[string]any{"a": canary, "v": make(chan int)}, "unserialisable_value"},
		{"func", map[string]any{"a": canary, "v": func() {}}, "unserialisable_value"},
		{"marshaller", map[string]any{"a": canary, "v": badMarshal{}}, "unserialisable_value"},
		{"cycle", map[string]any{"a": canary, "v": cyc}, "unserialisable_value"},
		{"date", map[string]any{"a": canary, "v": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, "invalid_date"},
		{"large", map[string]any{"a": canary, "v": strings.Repeat("x", MaxRequestBytes+1)}, "too_large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeEnforcer(t, true)
			c := NewEnforcerClient(f.srv.URL, "key", true)
			dec, err := c.Check(context.Background(), observeCheck(tc.args, Observe))
			if err == nil || dec.Decision != DecisionBlock {
				t.Fatalf("Check result changed: %v %v", dec, err)
			}
			bodies := f.bodies()
			if len(bodies) != 1 {
				t.Fatalf("want exactly one flagged request, got %d", len(bodies))
			}
			var m map[string]any
			if err := json.Unmarshal(bodies[0], &m); err != nil {
				t.Fatal(err)
			}
			if m["client_request_error"] != tc.want {
				t.Errorf("client_request_error = %v, want %s", m["client_request_error"], tc.want)
			}
			for _, k := range []string{"tool_args", "client_findings", "data_handling", "prompt_tokens"} {
				if _, ok := m[k]; ok {
					t.Errorf("flagged request must not carry %s", k)
				}
			}
			if bytes.Contains(bodies[0], []byte(canary)) {
				t.Error("argument value leaked into the flagged request")
			}
			if m["agent_id"] != "agent-1" || m["tool_name"] != "send_email" || m["session_id"] != "s1" ||
				m["enforcement_trace_id"] != "trace-1" || m["action_attestation_id"] != "att-1" {
				t.Errorf("identifying fields missing: %s", bodies[0])
			}
		})
	}
}

func TestFlaggedRequestGetsTraceAndAttestationWhenCallerLeftThemEmpty(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	req := observeCheck(map[string]any{"v": math.NaN()}, Observe)
	req.EnforcementTraceID, req.ActionAttestationID = "", ""
	_, _ = c.Check(context.Background(), req)
	var m map[string]any
	if bs := f.bodies(); len(bs) != 1 || json.Unmarshal(bs[0], &m) != nil || m["action_attestation_id"] == "" || m["action_attestation_id"] == nil {
		t.Fatalf("flagged request needs an attestation id: %v", m)
	}
}

func TestEnforceModeUnbuildableSendsNothing(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", false)
	dec, err := c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Block))
	if err == nil || dec.Decision != DecisionBlock || dec.Reason != "request could not be built" {
		t.Fatalf("%v %v", dec, err)
	}
	if len(f.bodies()) != 0 || f.healthReads() != 0 {
		t.Errorf("enforce mode must send nothing (enforce=%d health=%d)", len(f.bodies()), f.healthReads())
	}
}

func TestUnsupportedCapabilitySendsNothing(t *testing.T) {
	variants := map[string]func(*fakeEnforcer){
		"missing key": func(f *fakeEnforcer) {},
		"false":       func(f *fakeEnforcer) { f.healthJS = `{"capabilities":{"client_request_error":false}}` },
		"non-2xx":     func(f *fakeEnforcer) { f.health = 503; f.healthJS = `{"capabilities":{"client_request_error":true}}` },
		"garbage":     func(f *fakeEnforcer) { f.healthJS = `not json` },
	}
	for name, mod := range variants {
		t.Run(name, func(t *testing.T) {
			f := newFakeEnforcer(t, false)
			mod(f)
			c := NewEnforcerClient(f.srv.URL, "key", true)
			dec, err := c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
			if err == nil || dec.Decision != DecisionBlock || dec.Reason != "request could not be built" {
				t.Fatalf("%v %v", dec, err)
			}
			if len(f.bodies()) != 0 {
				t.Error("nothing may be sent when unsupported")
			}
		})
	}
}

func TestHealthUnreachableSendsNothing(t *testing.T) {
	f := newFakeEnforcer(t, true)
	url := f.srv.URL
	f.srv.Close()
	c := NewEnforcerClient(url, "key", true)
	dec, err := c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	if err == nil || dec.Reason != "request could not be built" {
		t.Fatalf("%v %v", dec, err)
	}
}

func TestCapabilityIsCachedAndExpires(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	for i := 0; i < 3; i++ {
		_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	}
	if f.healthReads() != 1 || len(f.bodies()) != 3 {
		t.Fatalf("health=%d flagged=%d, want 1 and 3", f.healthReads(), len(f.bodies()))
	}
	c.capability.mu.Lock()
	c.capability.expires = time.Now().Add(-time.Second)
	c.capability.mu.Unlock()
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	if f.healthReads() != 2 {
		t.Errorf("health reads after expiry = %d, want 2", f.healthReads())
	}
}

func TestUnsupportedAnswerIsCachedAndLoggedOnce(t *testing.T) {
	f := newFakeEnforcer(t, false)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	var buf bytes.Buffer
	restore := captureLog(&buf)
	for i := 0; i < 3; i++ {
		_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	}
	restore()
	if f.healthReads() != 1 {
		t.Errorf("health reads = %d, want 1", f.healthReads())
	}
	if n := strings.Count(buf.String(), "does not report client_request_error"); n != 1 {
		t.Errorf("unsupported logged %d times: %q", n, buf.String())
	}
}

func TestHealthyCallsNeverProbe(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": 1}, Observe))
	if f.healthReads() != 0 {
		t.Errorf("a buildable call must not read /health")
	}
}

func TestFlaggedFailureIsSwallowedAndUsageRestored(t *testing.T) {
	f := newFakeEnforcer(t, true)
	f.status = 500
	c := NewEnforcerClient(f.srv.URL, "key", false)
	c.usage.add(Usage{PromptTokens: 7})
	dec, err := c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	if err == nil || dec.Reason != "request could not be built" {
		t.Fatalf("%v %v", dec, err)
	}
	if len(f.bodies()) != 1 {
		t.Errorf("flagged request must not be retried, got %d", len(f.bodies()))
	}
	if u := c.usage.take(); u == nil || u.PromptTokens != 7 {
		t.Errorf("usage not restored: %+v", u)
	}
}

func TestFlaggedSendHasShortTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/v1/capabilities" {
			_, _ = w.Write([]byte(`{"capabilities":{"client_request_error":true}}`))
			return
		}
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	c := NewEnforcerClient(srv.URL, "key", true)
	start := time.Now()
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("observe call waited %v for the flagged request", d)
	}
}

func TestCulpritOutsideArgumentsSendsNothing(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	req := observeCheck(map[string]any{"v": 1}, Observe)
	req.TaskContext = map[string]any{"v": math.NaN()}
	_, err := c.Check(context.Background(), req)
	if err == nil || len(f.bodies()) != 0 {
		t.Errorf("err=%v sent=%d", err, len(f.bodies()))
	}
}

func TestFlaggedRequestDropsFindingsDataHandlingAndUsage(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	n := int64(5)
	body := enforcerRequest{
		AgentID: "a", ToolName: "t", SessionID: "s", EnforcementMode: Observe,
		ToolArgs:         map[string]any{"a": canary},
		ClientFindings:   &ClientFindings{},
		DataHandling:     map[string]any{"version": 1},
		PromptTokens:     &n,
		CompletionTokens: &n,
	}
	var buf bytes.Buffer
	restore := captureLog(&buf)
	c.recordUnbuiltRequest(context.Background(), body, requestErrorNonFinite)
	restore()
	bs := f.bodies()
	if len(bs) != 1 {
		t.Fatalf("sent %d", len(bs))
	}
	for _, k := range []string{"client_findings", "data_handling", "tool_args", "prompt_tokens", "completion_tokens", canary} {
		if bytes.Contains(bs[0], []byte(k)) {
			t.Errorf("flagged body contains %s: %s", k, bs[0])
		}
	}
	if strings.Contains(buf.String(), canary) {
		t.Errorf("log leaked a value: %s", buf.String())
	}
}

func TestClassifyRequestErrorNeverReadsMessages(t *testing.T) {
	// A marshaller whose error text echoes a value must not change the class
	// and the value must not reach a log line.
	args := map[string]any{"v": echoMarshal{}}
	if got := classifyRequestError(args); got != "unserialisable_value" {
		t.Errorf("got %q", got)
	}
	if got := classifyRequestError(map[string]any{"v": 1}); got != "" {
		t.Errorf("buildable args classified as %q", got)
	}
}

type echoMarshal struct{}

func (echoMarshal) MarshalJSON() ([]byte, error) { return nil, errCanary{} }

type errCanary struct{}

func (errCanary) Error() string { return canary }

func TestFlaggedRequestFreeTextOnlyWhenNoDataHandling(t *testing.T) {
	cases := []struct {
		name     string
		dh       *DataHandling
		wantText bool
	}{
		{"unset", nil, true},
		{"prompts only", &DataHandling{Prompts: ModeDrop}, false},
		{"tool arguments", &DataHandling{ToolArguments: ModeRedact}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeEnforcer(t, true)
			c := NewEnforcerClient(f.srv.URL, "key", true)
			if tc.dh != nil {
				c.WithDataHandling(tc.dh)
			}
			body := enforcerRequest{
				AgentID: "a1", TenantID: "t1", UserID: "u1", ToolName: "tool", SessionID: "s1",
				SessionToolCalls: []string{"x"}, ApprovedScope: []string{"y"}, Environment: "dev",
				EnforcementMode: Observe, TraceID: "tr", ActionAttestationID: "at", DataClassification: "internal",
				IdentityBinding: map[string]any{"actor": "u1", "extra_note": canary},
				TaskContext:     map[string]any{"n": canary}, Metadata: map[string]any{"n": canary},
				AuthContext: map[string]any{"n": canary}, DelegationContext: map[string]any{"n": canary},
				Purpose: canary, SessionIntent: canary, ModelName: canary, ModelProvider: canary,
				ModelArtifactID: canary, ModelArtifactVersion: canary,
				ToolArgs: map[string]any{"n": canary},
			}
			c.recordUnbuiltRequest(context.Background(), body, requestErrorNonFinite)
			bs := f.bodies()
			if len(bs) != 1 {
				t.Fatalf("sent %d", len(bs))
			}
			if got := bytes.Contains(bs[0], []byte(canary)); got != tc.wantText {
				t.Errorf("canary present=%v want %v: %s", got, tc.wantText, bs[0])
			}
			var m map[string]any
			_ = json.Unmarshal(bs[0], &m)
			for _, k := range []string{"agent_id", "tenant_id", "user_id", "tool_name", "session_id", "session_tool_calls",
				"approved_scope", "environment", "enforcement_mode", "identity_binding", "enforcement_trace_id",
				"action_attestation_id", "request_id", "occurred_at", "client_request_error", "data_classification"} {
				if _, ok := m[k]; !ok {
					t.Errorf("identifier %s missing", k)
				}
			}
			for _, k := range []string{"tool_args", "client_findings", "data_handling"} {
				if _, ok := m[k]; ok {
					t.Errorf("must not carry %s", k)
				}
			}
			ib, _ := m["identity_binding"].(map[string]any)
			if tc.wantText {
				if ib["extra_note"] != canary {
					t.Errorf("unset: caller identity binding should be kept: %v", ib)
				}
			} else if len(ib) != 3 || ib["agent_id"] != "a1" || ib["tenant_id"] != "t1" || ib["user_id"] != "u1" {
				t.Errorf("identity_binding must be exactly the id keys: %v", ib)
			}
		})
	}
}

func TestEveryRequestFieldIsInAnExplicitSet(t *testing.T) {
	seen := map[string]string{}
	for set, names := range map[string][]string{
		"identifier": flaggedIdentifierFields, "context": flaggedContextFields, "never": flaggedNeverFields,
	} {
		for _, n := range names {
			if prev, dup := seen[n]; dup {
				t.Errorf("%s is in both %s and %s", n, prev, set)
			}
			seen[n] = set
		}
	}
	typ := reflect.TypeOf(enforcerRequest{})
	for i := 0; i < typ.NumField(); i++ {
		if _, ok := seen[typ.Field(i).Name]; !ok {
			t.Errorf("enforcerRequest.%s is in no flagged-request field set: decide whether the flagged record may carry it", typ.Field(i).Name)
		}
	}
	for n := range seen {
		if _, ok := typ.FieldByName(n); !ok {
			t.Errorf("field set names %s, which enforcerRequest does not have", n)
		}
	}
}

func TestFailedHealthReadIsCachedBriefly(t *testing.T) {
	f := newFakeEnforcer(t, true)
	f.health = 503
	c := NewEnforcerClient(f.srv.URL, "key", true)
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	c.capability.mu.Lock()
	d := time.Until(c.capability.expires)
	c.capability.mu.Unlock()
	if d <= 0 || d > capabilityFailureTTL+time.Second {
		t.Errorf("a failed read is cached for %v, want about %v", d, capabilityFailureTTL)
	}
}

func TestCleanHealthAnswerIsCachedForTheLongTTL(t *testing.T) {
	for _, supported := range []bool{true, false} {
		f := newFakeEnforcer(t, supported)
		c := NewEnforcerClient(f.srv.URL, "key", true)
		_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
		c.capability.mu.Lock()
		d := time.Until(c.capability.expires)
		c.capability.mu.Unlock()
		if d < capabilityTTL-time.Minute {
			t.Errorf("supported=%v: clean answer cached for %v, want about %v", supported, d, capabilityTTL)
		}
	}
}

func TestHealthReadHasNoCredentialsAndFollowsNoRedirect(t *testing.T) {
	var mu sync.Mutex
	var healthAuth, otherHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/health":
			if r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != "" {
				healthAuth++
			}
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/elsewhere":
			otherHits++
		}
	}))
	defer srv.Close()
	c := NewEnforcerClient(srv.URL, "secret-key", true)
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
	mu.Lock()
	defer mu.Unlock()
	if healthAuth != 0 {
		t.Error("GET /health carried credentials")
	}
	if otherHits != 0 {
		t.Error("GET /health followed a redirect")
	}
}

func TestOversizedOrMalformedHealthBodyIsUnsupported(t *testing.T) {
	good := `{"capabilities":{"client_request_error":true}}`
	for name, body := range map[string]string{
		"padded past 64 KiB": good + strings.Repeat(" ", 70*1024),
		"trailing junk":      good + `{"x"`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeEnforcer(t, true)
			f.healthJS = body
			c := NewEnforcerClient(f.srv.URL, "key", true)
			_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
			if len(f.bodies()) != 0 {
				t.Error("must be unsupported")
			}
		})
	}
}

// The observe label still sends the argument-free record, but the call is blocked:
// the label no longer changes what the SDK does.
func TestTracerObserveLabelBlocksAndRecordsFlag(t *testing.T) {
	f := newFakeEnforcer(t, true)
	cfg := ApplyConfigDefaults(Config{AgentID: "a", TenantID: "t", Enforcement: Observe, EnforcerURL: f.srv.URL})
	tracer := NewTracer(cfg, NewSessionContext(cfg), nil)
	ran := false
	_, err := tracer.WrapTool("x", func(ctx context.Context, args ...any) (any, error) { ran = true; return nil, nil })(context.Background(), map[string]any{"v": math.NaN()})
	if err == nil || ran {
		t.Fatalf("a request that cannot be built must block whatever the label: ran=%v err=%v", ran, err)
	}
	if len(f.bodies()) != 1 || !bytes.Contains(f.bodies()[0], []byte(`"client_request_error":"non_finite_number"`)) {
		t.Fatalf("bodies: %q", f.bodies())
	}
}

func nanCheck(c *EnforcerClient) {
	_, _ = c.Check(context.Background(), observeCheck(map[string]any{"v": math.NaN()}, Observe))
}

func TestSupportedOnV1CapabilitiesReadsOnlyThatAndSends(t *testing.T) {
	f := newFakeEnforcer(t, false)
	f.v1, f.v1JS = 200, capTrue
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	if f.v1Reads() != 1 || f.healthReads() != 0 || len(f.bodies()) != 1 {
		t.Fatalf("v1=%d health=%d flagged=%d, want 1 0 1", f.v1Reads(), f.healthReads(), len(f.bodies()))
	}
}

func TestV1NotFoundFallsBackToHealth(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	if f.v1Reads() != 1 || f.healthReads() != 1 || len(f.bodies()) != 1 {
		t.Fatalf("v1=%d health=%d flagged=%d, want 1 1 1", f.v1Reads(), f.healthReads(), len(f.bodies()))
	}
}

func TestV1UnsupportedFallsBackToHealth(t *testing.T) {
	f := newFakeEnforcer(t, true)
	f.v1, f.v1JS = 200, `{"capabilities":{"client_request_error":false}}`
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	if f.healthReads() != 1 || len(f.bodies()) != 1 {
		t.Fatalf("health=%d flagged=%d, want 1 1", f.healthReads(), len(f.bodies()))
	}
}

func TestNeitherPathSupportedSendsNothing(t *testing.T) {
	f := newFakeEnforcer(t, false)
	f.v1, f.v1JS = 200, `{"capabilities":{}}`
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	if f.v1Reads() != 1 || f.healthReads() != 1 || len(f.bodies()) != 0 {
		t.Fatalf("v1=%d health=%d flagged=%d, want 1 1 0", f.v1Reads(), f.healthReads(), len(f.bodies()))
	}
}

func TestV1OversizedOrMalformedFallsBack(t *testing.T) {
	for name, body := range map[string]string{
		"padded past 64 KiB": capTrue + strings.Repeat(" ", 70*1024),
		"trailing junk":      capTrue + `{"x"`,
		"garbage":            `nope`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeEnforcer(t, true)
			f.v1, f.v1JS = 200, body
			c := NewEnforcerClient(f.srv.URL, "key", true)
			nanCheck(c)
			if f.healthReads() != 1 || len(f.bodies()) != 1 {
				t.Fatalf("health=%d flagged=%d, want 1 1", f.healthReads(), len(f.bodies()))
			}
		})
	}
}

func TestV1ServerErrorFallsBackToHealth(t *testing.T) {
	f := newFakeEnforcer(t, true)
	f.v1, f.v1JS = 503, capTrue
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	if f.healthReads() != 1 || len(f.bodies()) != 1 {
		t.Fatalf("health=%d flagged=%d, want 1 1", f.healthReads(), len(f.bodies()))
	}
}

func TestV1AnswerIsCachedForTheLongTTLAndNotReread(t *testing.T) {
	f := newFakeEnforcer(t, false)
	f.v1, f.v1JS = 200, capTrue
	c := NewEnforcerClient(f.srv.URL, "key", true)
	for i := 0; i < 3; i++ {
		nanCheck(c)
	}
	if f.v1Reads() != 1 || len(f.bodies()) != 3 {
		t.Fatalf("v1=%d flagged=%d, want 1 3", f.v1Reads(), len(f.bodies()))
	}
	c.capability.mu.Lock()
	d := time.Until(c.capability.expires)
	c.capability.mu.Unlock()
	if d < capabilityTTL-time.Minute {
		t.Errorf("cached for %v, want about %v", d, capabilityTTL)
	}
}

func TestBothPathsFailingIsCachedBriefly(t *testing.T) {
	f := newFakeEnforcer(t, true)
	f.v1, f.health = 500, 503
	c := NewEnforcerClient(f.srv.URL, "key", true)
	nanCheck(c)
	nanCheck(c)
	if f.v1Reads() != 1 || f.healthReads() != 1 {
		t.Errorf("v1=%d health=%d, want 1 1 (failure cached)", f.v1Reads(), f.healthReads())
	}
	c.capability.mu.Lock()
	d := time.Until(c.capability.expires)
	c.capability.mu.Unlock()
	if d <= 0 || d > capabilityFailureTTL+time.Second {
		t.Errorf("failure cached for %v, want about %v", d, capabilityFailureTTL)
	}
}

func TestV1ReadHasNoCredentials(t *testing.T) {
	f := newFakeEnforcer(t, false)
	f.v1, f.v1JS = 200, capTrue
	c := NewEnforcerClient(f.srv.URL, "secret-key", true)
	nanCheck(c)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.v1Hdr.Get("X-Api-Key") != "" || f.v1Hdr.Get("Authorization") != "" {
		t.Error("GET /v1/capabilities carried credentials")
	}
}

func TestCapabilityReadsCarryNoCredentialsAndFollowNoRedirect(t *testing.T) {
	var mu sync.Mutex
	var auth, elsewhere, reads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/capabilities", "/health":
			reads++
			if r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != "" {
				auth++
			}
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/elsewhere":
			elsewhere++
		}
	}))
	defer srv.Close()
	c := NewEnforcerClient(srv.URL, "secret-key", true)
	nanCheck(c)
	mu.Lock()
	defer mu.Unlock()
	if reads != 2 || auth != 0 || elsewhere != 0 {
		t.Errorf("reads=%d auth=%d followed=%d, want 2 0 0", reads, auth, elsewhere)
	}
}
