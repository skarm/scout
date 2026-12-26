package review

import (
	"context"
	"encoding/json"
	"errors"
	"maps"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/knowledge"
)

// Router deterministically selects an explicitly configured provider for each
// semantic stage. It never retries another model after an error. Providers and
// endpoints are operator code/configuration, never selected from scanned data.
type Router struct {
	providers  map[string]Provider
	identities map[string]Identity
	identity   Identity
}

// NewRouter validates explicit mode overrides and a required default provider.
// It copies routing configuration and never configures fallback retries.
func NewRouter(defaultProvider Provider, overrides map[string]Provider) (*Router, error) {
	if defaultProvider == nil {
		return nil, errors.New("explicit default review provider required")
	}

	defaultID, err := routeIdentity(defaultProvider)
	if err != nil {
		return nil, err
	}

	r := &Router{providers: map[string]Provider{}}
	ids := map[string]Identity{}

	modes := knowledge.Modes()
	for _, mode := range modes {
		r.providers[mode] = defaultProvider
		ids[mode] = defaultID
	}

	for mode, p := range overrides {
		if _, ok := r.providers[mode]; !ok || p == nil {
			return nil, errors.New("invalid provider route")
		}

		id, err := routeIdentity(p)
		if err != nil {
			return nil, err
		}

		r.providers[mode] = p
		ids[mode] = id
	}

	r.identities = ids
	b, _ := json.Marshal(ids)
	h := hashBytes(b)
	r.identity = Identity{Provider: "explicit-mode-router", Model: "routes:" + h, SettingsSHA256: h}

	return r, nil
}

// Read adapter identity once so validation, hashing and Routes agree even
// when a caller-supplied adapter changes its reported identity.
func routeIdentity(p Provider) (id Identity, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("review provider identity failed")
		}
	}()

	id = p.Identity()

	return id, id.Validate()
}

// Identity returns the digest-bound identity of the configured provider
// routes.
func (r *Router) Identity() Identity { return r.identity }

// Routes returns an independent map of review modes to requested provider
// identities.
func (r *Router) Routes() map[string]Identity {
	return maps.Clone(r.identities)
}

// Complete dispatches a bounded, unambiguous request to its configured mode
// provider. Provider failure does not select another route.
func (r *Router) Complete(ctx context.Context, b []byte) (Completion, error) {
	if ctx == nil || len(b) > MaxRequestBytes {
		return Completion{}, errors.New("invalid routed request")
	}

	tree, e := jsonconfig.Parse(ctx, string(b))
	if e != nil {
		return Completion{}, reviewJSONError(e, errors.New("ambiguous routed request"))
	}

	mode, ok := tree.Get(fieldMode).Text()

	p := r.providers[mode]
	if !ok || p == nil || aliases(tree, fieldMode) {
		return Completion{}, errors.New("unknown review mode")
	}
	// No fallback: the caller's ledger retains the selected provider's failure.
	return p.Complete(ctx, b)
}
