package thoth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ithoth "github.com/atensecurity/thoth-go/_internal_thoth"
)

var enforcementEnvNames = []string{"THOTH_ENFORCEMENT_MODE", "THOTH_ENFORCEMENT"}

// The enforcement mode is a code-only setting: neither variable is read in either direction.
func TestApplyEnvFallbacksIgnoresEnforcementVariables(t *testing.T) {
	for _, name := range enforcementEnvNames {
		for _, value := range []string{"observe", "OBSERVE", "step_up", "progressive", "block"} {
			t.Setenv(name, value)
			cfg := applyEnvFallbacks(Config{})
			if cfg.Enforcement != "" {
				t.Fatalf("%s=%s set Config.Enforcement to %q", name, value, cfg.Enforcement)
			}
			if got := toInternalConfig(cfg).Enforcement; got != ithoth.Block {
				t.Fatalf("%s=%s: mode %q, want the default %q", name, value, got, ithoth.Block)
			}
		}
		t.Setenv(name, "block")
		if got := toInternalConfig(applyEnvFallbacks(Config{Enforcement: "observe"})).Enforcement; got != ithoth.Observe {
			t.Fatalf("%s=block changed Config.Enforcement observe to %q", name, got)
		}
		t.Setenv(name, "")
	}
}

func TestEnforcementVariablesWarnOnce(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(previous)

	enforcementEnvWarned = sync.Once{}
	for _, name := range enforcementEnvNames {
		t.Setenv(name, "")
	}
	applyEnvFallbacks(Config{})
	if strings.Contains(buf.String(), "THOTH_ENFORCEMENT") {
		t.Fatalf("warned with the variables unset: %s", buf.String())
	}

	t.Setenv("THOTH_ENFORCEMENT_MODE", "observe")
	applyEnvFallbacks(Config{})
	t.Setenv("THOTH_ENFORCEMENT", "observe")
	applyEnvFallbacks(Config{})
	applyEnvFallbacks(Config{Enforcement: "block"})
	if got := strings.Count(buf.String(), "no longer honoured"); got != 1 {
		t.Fatalf("warned %d times, want 1: %s", got, buf.String())
	}
	want := "THOTH_ENFORCEMENT_MODE is set but is no longer honoured; the enforcement mode is set in code (Config.Enforcement)"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("warning %q does not contain %q", buf.String(), want)
	}
}

func TestEnforcementVariableWarningNamesTheLegacyAlias(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(previous)

	enforcementEnvWarned = sync.Once{}
	t.Setenv("THOTH_ENFORCEMENT_MODE", "")
	t.Setenv("THOTH_ENFORCEMENT", "observe")
	applyEnvFallbacks(Config{})
	if !strings.Contains(buf.String(), "THOTH_ENFORCEMENT is set but is no longer honoured") {
		t.Fatalf("warning %q does not name THOTH_ENFORCEMENT", buf.String())
	}
}

// With observe in the environment and nothing set in code, a BLOCK from Thoth still blocks.
func TestEnforcementVariablesDoNotStopABlock(t *testing.T) {
	var sentMode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v1/enforce") {
			return
		}
		var body struct {
			EnforcementMode string `json:"enforcement_mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sentMode = body.EnforcementMode
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":"BLOCK","reason":"not allowed"}`))
	}))
	defer srv.Close()
	t.Setenv("THOTH_TOOL_INVENTORY", "off")
	t.Setenv("THOTH_ENFORCEMENT_MODE", "observe")
	t.Setenv("THOTH_ENFORCEMENT", "observe")
	client, err := NewClient(Config{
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
	ran := false
	tool := client.WrapTool("some_tool", func(_ context.Context, _ string) (string, error) {
		ran = true
		return "ok", nil
	})
	_, err = tool(context.Background(), "payload")
	var violation *PolicyViolationError
	if ran || !errors.As(err, &violation) {
		t.Fatalf("ran=%v err=%v, want the call blocked", ran, err)
	}
	if sentMode != "block" {
		t.Fatalf("enforcement_mode sent = %q, want block", sentMode)
	}
}
