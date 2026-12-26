package thoth

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"math"
	"strings"
	"testing"
)

const promptText = "delete the patient table"

func sentPromptRef(t *testing.T, body []byte) (any, bool) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	ref, ok := m["prompt_ref"]
	return ref, ok
}

func TestPromptRefGoesWithCallsMadeWithTheContext(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", false)
	outer := WithPromptRef(context.Background(), "msg-1")
	inner := WithPromptRef(outer, "msg:2.b_c")
	longest := strings.Repeat("a", 128)
	for _, ctx := range []context.Context{context.Background(), outer, inner, WithPromptRef(outer, longest)} {
		if _, err := c.Check(ctx, observeCheck(nil, Block)); err != nil {
			t.Fatal(err)
		}
	}
	want := []any{nil, "msg-1", "msg:2.b_c", longest}
	for i, body := range f.bodies() {
		ref, ok := sentPromptRef(t, body)
		if ref != want[i] || ok != (want[i] != nil) {
			t.Errorf("call %d: prompt_ref = %v (present %v), want %v", i, ref, ok, want[i])
		}
	}
}

func TestPromptRefThatDoesNotFitIsLeftOutAndNotLogged(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })
	for _, ref := range []string{"", promptText, strings.Repeat("a", 129), "café", "id\n"} {
		f := newFakeEnforcer(t, true)
		c := NewEnforcerClient(f.srv.URL, "key", false)
		ctx := WithPromptRef(WithPromptRef(context.Background(), "outer"), ref)
		dec, err := c.Check(ctx, observeCheck(nil, Block))
		if err != nil || dec.Decision != DecisionAllow {
			t.Fatalf("%q changed the answer: %v %v", ref, dec, err)
		}
		if got, ok := sentPromptRef(t, f.bodies()[0]); ok {
			t.Errorf("%q: sent prompt_ref %v", ref, got)
		}
	}
	if !strings.Contains(logs.String(), "it is left out") || strings.Contains(logs.String(), promptText) {
		t.Errorf("unexpected log: %s", logs.String())
	}
}

func TestPromptRefGoesWithARequestThatCouldNotBeBuilt(t *testing.T) {
	f := newFakeEnforcer(t, true)
	c := NewEnforcerClient(f.srv.URL, "key", false)
	ctx := WithPromptRef(context.Background(), "msg-1")
	if _, err := c.Check(ctx, observeCheck(map[string]any{"v": math.NaN()}, Observe)); err == nil {
		t.Fatal("want an error")
	}
	if len(f.bodies()) != 1 {
		t.Fatalf("want one flagged request, got %d", len(f.bodies()))
	}
	if ref, _ := sentPromptRef(t, f.bodies()[0]); ref != "msg-1" {
		t.Errorf("prompt_ref = %v", ref)
	}
}
