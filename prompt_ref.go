package thoth

import (
	"context"

	ithoth "github.com/atensecurity/thoth-go/_internal_thoth"
)

// WithPromptRef returns a context that names the prompt behind the governed
// calls made with it.
//
// ref is your own ID for the prompt, such as a message or trace ID: 1 to 128
// letters, digits, '.', '_', ':' or '-'. Thoth records it with each decision,
// so a reviewer can find the prompt in your logs. Never pass the prompt itself.
// The ID never affects a decision, and one that does not fit is left out with a
// warning.
func WithPromptRef(ctx context.Context, ref string) context.Context {
	return ithoth.WithPromptRef(ctx, ref)
}
