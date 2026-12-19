//go:build !coreonly

package frontend_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/frontend"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

func TestTOMLMappingBudget(t *testing.T) {
	opts := frontend.DefaultOptions()
	opts.TOML = true
	opts.Timeout = frontend.MaxTimeout
	var source strings.Builder
	// One root plus one key and one value per member.
	for i := 1; i <= jsonconfig.MaxNodes/2; i++ {
		fmt.Fprintf(&source, "k%d=1\n", i)
		if i < jsonconfig.MaxNodes/2-1 {
			continue
		}
		_, builtinErr := jsonconfig.ParseTOML(t.Context(), source.String())
		_, frontendErr := frontend.Parse(t.Context(), opts, "toml", source.String())
		over := 1+2*i > jsonconfig.MaxNodes
		var failure *frontend.Failure
		if over && (!errors.As(frontendErr, &failure) || failure.Category != frontend.CodeLimit) {
			t.Fatalf("expected limit, got %v", frontendErr)
		}
		if (builtinErr != nil) != over || (frontendErr != nil) != over {
			t.Fatalf("%d members: builtin=%v frontend=%v", i, builtinErr, frontendErr)
		}
	}
}
