package thoth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	thoth "github.com/atensecurity/thoth-go/_internal_thoth"
)

// The shared refusal contract (testdata/sdk/refusal_golden.json): every SDK answers a billing
// refusal the same way. The Python and TypeScript SDKs run the same cases against the same
// bytes, and scripts/release/test_sdk_refusal_golden.py fails if the four copies of the file
// drift apart.

type refusalCase struct {
	Name   string `json:"name"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	Expect struct {
		Decision           string  `json:"decision"`
		Reason             string  `json:"reason"`
		DecisionReasonCode *string `json:"decision_reason_code"`
	} `json:"expect"`
}

type refusalGolden struct {
	DefaultMessage string        `json:"default_message"`
	DefaultCode    string        `json:"default_code"`
	Cases          []refusalCase `json:"cases"`
}

func loadRefusalGolden(t *testing.T) refusalGolden {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(currentFile), "..", "testdata", "sdk", "refusal_golden.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var file struct {
		BillingRefusal refusalGolden `json:"billing_refusal"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return file.BillingRefusal
}

func TestEnforcerClient_RefusalAnswersMatchTheSharedContract(t *testing.T) {
	golden := loadRefusalGolden(t)
	for _, failOpen := range []bool{true, false} {
		for _, c := range golden.Cases {
			c := c
			name := c.Name
			if failOpen {
				name += " (fail-open on)"
			} else {
				name += " (fail-open off)"
			}
			t.Run(name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(c.Status)
					_, _ = w.Write([]byte(c.Body))
				}))
				defer srv.Close()

				client := thoth.NewEnforcerClient(srv.URL, "", failOpen)
				dec, _ := client.Check(context.Background(), thoth.CheckRequest{
					ToolName: "read_file", SessionID: "sess-1", SessionToolCalls: []string{"read_file"},
				})

				if string(dec.Decision) != c.Expect.Decision {
					t.Fatalf("Decision = %q, want %q", dec.Decision, c.Expect.Decision)
				}
				if dec.Reason != c.Expect.Reason {
					t.Fatalf("Reason = %q, want %q", dec.Reason, c.Expect.Reason)
				}
				want := ""
				if c.Expect.DecisionReasonCode != nil {
					want = *c.Expect.DecisionReasonCode
				}
				if dec.DecisionReasonCode != want {
					t.Fatalf("DecisionReasonCode = %q, want %q", dec.DecisionReasonCode, want)
				}
			})
		}
	}
}

func TestEnforcerClient_BillingAnswerIsNotAnError(t *testing.T) {
	// A billing refusal is a decision, as in the Python SDK: the caller sees the block and its
	// message, not a transport error that the observe path would swallow.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"type":"billing_error","code":"not_an_error_probe","message":"pay"}}`))
	}))
	defer srv.Close()

	client := thoth.NewEnforcerClient(srv.URL, "", true)
	dec, err := client.Check(context.Background(), thoth.CheckRequest{
		ToolName: "read_file", SessionID: "sess-1", SessionToolCalls: []string{"read_file"},
	})

	if err != nil {
		t.Fatalf("a billing refusal returned an error: %v", err)
	}
	if dec.Decision != thoth.DecisionBlock || dec.Reason != "pay" {
		t.Fatalf("got %q %q", dec.Decision, dec.Reason)
	}
}

func TestEnforcerClient_BillingReasonIsLoggedOnce(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"type":"billing_error","code":"logged_once_probe","message":"logged once message"}}`))
	}))
	defer srv.Close()

	client := thoth.NewEnforcerClient(srv.URL, "", false)
	for i := 0; i < 3; i++ {
		_, _ = client.Check(context.Background(), thoth.CheckRequest{
			ToolName: "read_file", SessionID: "sess-1", SessionToolCalls: []string{"read_file"},
		})
	}

	if got := strings.Count(logs.String(), "logged once message"); got != 1 {
		t.Fatalf("billing message logged %d times, want 1", got)
	}
}

func TestEnforcerClient_OversizedBillingBodyIsAnOrdinaryRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		padding := strings.Repeat("a", 9*1024)
		_, _ = w.Write([]byte(`{"error":{"type":"billing_error","code":"oversize_probe","message":"` + padding + `"}}`))
	}))
	defer srv.Close()

	client := thoth.NewEnforcerClient(srv.URL, "", false)
	dec, _ := client.Check(context.Background(), thoth.CheckRequest{
		ToolName: "read_file", SessionID: "sess-1", SessionToolCalls: []string{"read_file"},
	})

	if dec.Reason != "enforcer rejected request (status=402)" {
		t.Fatalf("Reason = %q", dec.Reason)
	}
}
