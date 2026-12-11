package thoth

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fail-open is a code-only setting: THOTH_FAIL_OPEN is not read in either direction.
func TestApplyEnvFallbacksIgnoresFailOpenVariable(t *testing.T) {
	for _, value := range []string{"true", "1", "TRUE", "t"} {
		t.Setenv("THOTH_FAIL_OPEN", value)
		if applyEnvFallbacks(Config{}).FailOpen {
			t.Fatalf("THOTH_FAIL_OPEN=%s turned fail-open on", value)
		}
	}
	t.Setenv("THOTH_FAIL_OPEN", "false")
	if !applyEnvFallbacks(Config{FailOpen: true}).FailOpen {
		t.Fatal("THOTH_FAIL_OPEN=false turned off Config.FailOpen")
	}
}

func TestFailOpenVariableWarnsOnce(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(previous)

	failOpenEnvWarned = sync.Once{}
	t.Setenv("THOTH_FAIL_OPEN", "")
	applyEnvFallbacks(Config{})
	if strings.Contains(buf.String(), "THOTH_FAIL_OPEN") {
		t.Fatalf("warned with the variable unset: %s", buf.String())
	}

	t.Setenv("THOTH_FAIL_OPEN", "true")
	applyEnvFallbacks(Config{})
	applyEnvFallbacks(Config{})
	if got := strings.Count(buf.String(), "THOTH_FAIL_OPEN is set but is no longer honoured"); got != 1 {
		t.Fatalf("warned %d times, want 1: %s", got, buf.String())
	}
}

func failOpenTestCall(t *testing.T, status int, failOpen bool) (ran bool, err error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/enforce") {
			w.WriteHeader(status)
		}
	}))
	defer srv.Close()
	t.Setenv("THOTH_TOOL_INVENTORY", "off")
	client, err := NewClient(Config{
		APIURL:      srv.URL,
		APIKey:      "test-key",
		TenantID:    "test-tenant",
		AgentID:     "test-agent",
		Timeout:     2 * time.Second,
		FailOpen:    failOpen,
		Enforcement: "block",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()
	tool := client.WrapTool("some_tool", func(_ context.Context, _ string) (string, error) {
		ran = true
		return "ok", nil
	})
	_, err = tool(context.Background(), "payload")
	return ran, err
}

func TestFailOpenVariableDoesNotAllowOnOutage(t *testing.T) {
	t.Setenv("THOTH_FAIL_OPEN", "true")
	ran, err := failOpenTestCall(t, http.StatusServiceUnavailable, false)
	var violation *PolicyViolationError
	if ran || !errors.As(err, &violation) {
		t.Fatalf("ran=%v err=%v, want the call blocked", ran, err)
	}
	if violation.Reason != "enforcer unavailable (status=503)" {
		t.Fatalf("reason %q", violation.Reason)
	}
}

func TestFailOpenInCodeStillAllowsOn5xx(t *testing.T) {
	t.Setenv("THOTH_FAIL_OPEN", "false")
	for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable} {
		ran, err := failOpenTestCall(t, status, true)
		if !ran || err != nil {
			t.Fatalf("status %d: ran=%v err=%v, want the tool to run", status, ran, err)
		}
	}
}

func TestRateLimitedBlocksWithFailOpenInCode(t *testing.T) {
	for _, failOpen := range []bool{true, false} {
		ran, err := failOpenTestCall(t, http.StatusTooManyRequests, failOpen)
		var violation *PolicyViolationError
		if ran || !errors.As(err, &violation) {
			t.Fatalf("failOpen=%v: ran=%v err=%v, want the call blocked", failOpen, ran, err)
		}
		if violation.Reason != "enforcer rate limited (status=429)" {
			t.Fatalf("failOpen=%v: reason %q", failOpen, violation.Reason)
		}
	}
}
