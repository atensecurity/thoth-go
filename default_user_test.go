package thoth

import "testing"

// Without a user the enforcer has no human principal and refuses a new agent's first
// call (identity_missing_fields), in observe mode too. The Python and TypeScript SDKs
// send "system"; Go does the same, and a user the caller names always wins.
func TestApplyEnvFallbacksUserID(t *testing.T) {
	t.Setenv("THOTH_USER_ID", "")
	if got := applyEnvFallbacks(Config{}).UserID; got != "system" {
		t.Fatalf("no UserID or THOTH_USER_ID: got %q, want %q", got, "system")
	}
	if got := applyEnvFallbacks(Config{UserID: "   "}).UserID; got != "system" {
		t.Fatalf("blank UserID: got %q, want %q", got, "system")
	}

	t.Setenv("THOTH_USER_ID", "env-user@example.com")
	if got := applyEnvFallbacks(Config{}).UserID; got != "env-user@example.com" {
		t.Fatalf("THOTH_USER_ID set: got %q", got)
	}
	if got := applyEnvFallbacks(Config{UserID: "code-user@example.com"}).UserID; got != "code-user@example.com" {
		t.Fatalf("Config.UserID must win over THOTH_USER_ID: got %q", got)
	}
}
