package thoth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"reflect"
	"sync"
	"time"

	"github.com/google/uuid"
)

// The closed set of values the enforcer accepts in client_request_error. Any
// other value is a 422 on the server, so classification never invents one.
const (
	requestErrorNonFinite    = "non_finite_number"
	requestErrorUnserialised = "unserialisable_value"
	requestErrorTooDeep      = "too_deep"
	requestErrorInvalidDate  = "invalid_date"
	requestErrorTooLarge     = "too_large"
)

const (
	// capabilityTTL is how long a /health answer is trusted, so a deploy is noticed.
	capabilityTTL = 10 * time.Minute
	// capabilityFailureTTL is how long an error, timeout, non-2xx or malformed
	// answer is remembered, so a transient failure heals quickly.
	capabilityFailureTTL = 60 * time.Second
	// requestErrorTimeout bounds the capability read and the flagged send each,
	// so observe never waits long on a record.
	requestErrorTimeout = 2 * time.Second
	// maxWalkDepth bounds the argument walk; deeper values are too_deep.
	maxWalkDepth = 10000
	// maxHealthBytes caps how much of a /health reply is read.
	maxHealthBytes = 64 * 1024
)

type capabilityCache struct {
	mu        sync.Mutex
	expires   time.Time
	supported bool
	loggedOff sync.Once
	loggedErr sync.Once
}

// classifyRequestError names why the arguments could not be encoded. It looks at
// error types and at its own walk of the arguments, never at an error message,
// because a marshal error message can quote part of a value. An empty result
// means the arguments themselves encode fine (the culprit is elsewhere).
func classifyRequestError(args map[string]any) string {
	if args == nil {
		return ""
	}
	if _, err := json.Marshal(args); err == nil {
		return ""
	} else {
		walk := &argWalk{seen: map[uintptr]bool{}}
		if kind := walk.visit(reflect.ValueOf(args), 0); kind != "" {
			return kind
		}
		var me *json.MarshalerError
		if errors.As(err, &me) && (me.Type == reflect.TypeOf(time.Time{}) || me.Type == reflect.TypeOf(&time.Time{})) {
			return requestErrorInvalidDate
		}
		return requestErrorUnserialised
	}
}

type argWalk struct{ seen map[uintptr]bool }

// visit returns non_finite_number or too_deep when it finds one, else "".
func (w *argWalk) visit(v reflect.Value, depth int) string {
	if depth > maxWalkDepth {
		return requestErrorTooDeep
	}
	if !v.IsValid() {
		return ""
	}
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return requestErrorNonFinite
		}
	case reflect.Interface:
		if !v.IsNil() {
			return w.visit(v.Elem(), depth+1)
		}
	case reflect.Ptr:
		if v.IsNil() || w.skipsWalk(v.Type()) || w.revisit(v.Pointer()) {
			return ""
		}
		return w.visit(v.Elem(), depth+1)
	case reflect.Map:
		if v.IsNil() || w.revisit(v.Pointer()) {
			return ""
		}
		it := v.MapRange()
		for it.Next() {
			if k := w.visit(it.Value(), depth+1); k != "" {
				return k
			}
		}
	case reflect.Slice:
		if v.IsNil() || v.Len() == 0 || w.revisit(v.Pointer()) {
			return ""
		}
		fallthrough
	case reflect.Array:
		if w.skipsWalk(v.Type()) {
			return ""
		}
		for i := 0; i < v.Len(); i++ {
			if k := w.visit(v.Index(i), depth+1); k != "" {
				return k
			}
		}
	case reflect.Struct:
		if w.skipsWalk(v.Type()) {
			return ""
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).PkgPath != "" {
				continue
			}
			if k := w.visit(v.Field(i), depth+1); k != "" {
				return k
			}
		}
	}
	return ""
}

// skipsWalk is true for types that encode themselves; their fields say nothing
// about what they produce.
func (w *argWalk) skipsWalk(t reflect.Type) bool {
	pt := reflect.PtrTo(t)
	return t.Implements(jsonMarshalerType) || pt.Implements(jsonMarshalerType) ||
		t.Implements(textMarshalerType) || pt.Implements(textMarshalerType)
}

// revisit reports whether the pointer was already walked (a cycle or a shared value).
func (w *argWalk) revisit(p uintptr) bool {
	if w.seen[p] {
		return true
	}
	w.seen[p] = true
	return false
}

// capabilitySupported says whether the enforcer records client_request_error. It
// reads GET /v1/capabilities, then GET /health, at most once per capabilityTTL, treats a missing key, any
// error and any non-2xx as unsupported, and logs the unsupported answer once.
func (c *EnforcerClient) capabilitySupported(ctx context.Context) bool {
	c.capability.mu.Lock()
	defer c.capability.mu.Unlock()
	if time.Now().Before(c.capability.expires) {
		return c.capability.supported
	}
	supported, clean := c.readCapability(ctx)
	c.capability.supported = supported
	ttl := capabilityTTL
	if !clean {
		ttl = capabilityFailureTTL
	}
	c.capability.expires = time.Now().Add(ttl)
	if !supported {
		c.capability.loggedOff.Do(func() {
			log.Printf("thoth: observe: the enforcer does not report client_request_error is supported; a request the SDK cannot build is not recorded")
		})
	}
	return supported
}

// readCapability reads GET /v1/capabilities first (on the hosted API only /v1/*
// reaches the enforcer) and, unless that answers supported, falls back to
// GET /health, which an older or customer-hosted enforcer serves. A supported
// first answer sends no second request; otherwise the /health result is the
// final outcome. clean is true only for a well-formed 2xx answer.
func (c *EnforcerClient) readCapability(ctx context.Context) (supported, clean bool) {
	if supported, _ := c.readCapabilityAt(ctx, "/v1/capabilities"); supported {
		return true, true
	}
	return c.readCapabilityAt(ctx, "/health")
}

// readCapabilityAt reads one capability endpoint. clean is true only for a
// well-formed 2xx answer (supported or not); anything else is unsupported and
// not clean. The request carries no credentials (the endpoints are
// unauthenticated) and follows no redirect, so the key can never be sent
// elsewhere. Each read has its own deadline.
func (c *EnforcerClient) readCapabilityAt(ctx context.Context, path string) (supported, clean bool) {
	ctx, cancel := context.WithTimeout(ctx, requestErrorTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return false, false
	}
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthBytes+1))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || len(raw) > maxHealthBytes {
		return false, false
	}
	var body struct {
		Capabilities map[string]any `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return false, false
	}
	v, _ := body.Capabilities["client_request_error"].(bool)
	return v, true
}

// recordUnbuiltRequest is the observe-only record of a request the SDK could not
// build. It sends a second, small request carrying only the closed-set class and
// the identifying fields, with no arguments, findings, usage or data-handling
// declaration, and ignores the reply. Every failure is swallowed (logged once):
// observe never blocks or fails the call. reqBody is the request that failed.
func (c *EnforcerClient) recordUnbuiltRequest(ctx context.Context, reqBody enforcerRequest, class string) {
	if class == "" || reqBody.EnforcementMode != Observe {
		return
	}
	if !c.capabilitySupported(ctx) {
		return
	}
	withContext := c.dataHandling == nil
	idBinding := reqBody.IdentityBinding
	if !withContext {
		// Only the id keys the SDK sets by default; the caller's entries may be free text.
		idBinding = map[string]any{"agent_id": reqBody.AgentID, "tenant_id": reqBody.TenantID}
		if reqBody.UserID != "" {
			idBinding["user_id"] = reqBody.UserID
		}
	}
	reqBody = flaggedRequest(reqBody, withContext)
	reqBody.IdentityBinding = idBinding
	reqBody.ClientRequestError = class
	reqBody.RequestID = uuid.NewString()
	if reqBody.TraceID == "" {
		reqBody.TraceID = uuid.NewString()
	}
	if reqBody.ActionAttestationID == "" {
		reqBody.ActionAttestationID = uuid.NewString()
	}
	buf, err := json.Marshal(reqBody)
	if err != nil || len(buf) > MaxRequestBytes {
		// The culprit is outside the arguments, or the context is too large:
		// nothing is sent, as before this record existed.
		return
	}
	ctx, cancel := context.WithTimeout(ctx, requestErrorTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/enforce", bytes.NewReader(buf))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		c.capability.loggedErr.Do(func() {
			log.Printf("thoth: observe: could not record an unbuildable request (%T); not retried", err)
		})
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHealthBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.capability.loggedErr.Do(func() {
			log.Printf("thoth: observe: could not record an unbuildable request (status %d); not retried", resp.StatusCode)
		})
	}
}

func (c *EnforcerClient) setAuth(req *http.Request) {
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		req.Header.Set("X-Api-Key", c.apiKey)
	}
}

// The flagged request is built from explicit field sets, never by blanking
// fields one at a time, so a field added to enforcerRequest cannot reach it by
// default: a test fails until the new field is placed in one set.
var (
	// flaggedIdentifierFields are always sent (identity_binding is rebuilt from
	// ids alone when data handling is configured).
	flaggedIdentifierFields = []string{
		"RequestID", "AgentID", "TenantID", "UserID", "ToolName", "SessionID", "IdentityBinding",
		"ApprovedScope", "SessionToolCalls", "EnforcementMode", "Environment", "TraceID",
		"ActionAttestationID", "OccurredAt", "PromptRef", "DataClassification", "ClientRequestError",
	}
	// flaggedContextFields are free text or caller context: sent only when no
	// data handling is configured (as before), because this request skips the
	// data-handling transform.
	flaggedContextFields = []string{
		"SessionIntent", "Purpose", "TaskContext", "ModelName", "ModelProvider", "ModelArtifactID",
		"ModelArtifactVersion", "AuthContext", "DelegationContext", "Metadata",
	}
	// flaggedNeverFields are never sent: arguments, findings, the declaration of
	// what was withheld, and usage (which rides on the next call instead).
	flaggedNeverFields = []string{
		"ToolArgs", "PromptTokens", "CompletionTokens", "EstimatedCostUSD", "ClientFindings", "DataHandling",
	}
)

// flaggedRequest copies only the allowed fields of the failed request.
func flaggedRequest(full enforcerRequest, withContext bool) enforcerRequest {
	src := reflect.ValueOf(full)
	var out enforcerRequest
	dst := reflect.ValueOf(&out).Elem()
	sets := [][]string{flaggedIdentifierFields}
	if withContext {
		sets = append(sets, flaggedContextFields)
	}
	for _, set := range sets {
		for _, name := range set {
			dst.FieldByName(name).Set(src.FieldByName(name))
		}
	}
	return out
}
