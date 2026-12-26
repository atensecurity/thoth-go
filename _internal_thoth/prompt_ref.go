package thoth

import (
	"context"
	"log"
	"regexp"
)

// The enforcer keeps the same shape: no spaces, so prompt text cannot be sent
// in its place.
var promptRefShape = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

type promptRefKey struct{}

// WithPromptRef returns a context that names the prompt behind the governed
// calls made with it. An ID that does not fit is left out with a warning.
func WithPromptRef(ctx context.Context, ref string) context.Context {
	if !promptRefShape.MatchString(ref) {
		// The value is not logged: it may be the prompt.
		log.Printf("thoth: WARN: WithPromptRef needs an ID of 1 to 128 letters, digits, '.', '_', ':' or '-'; it is left out")
		// It never leaves an outer context's ID on these calls.
		ref = ""
	}
	return context.WithValue(ctx, promptRefKey{}, ref)
}

func promptRefFrom(ctx context.Context) string {
	ref, _ := ctx.Value(promptRefKey{}).(string)
	return ref
}
