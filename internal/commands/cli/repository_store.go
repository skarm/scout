package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"os"
	"time"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/attestation"
	"github.com/skarm/scout/internal/distribution/repopack"
	"github.com/skarm/scout/internal/textmatch"
)

const (
	storeSchema    = "scout.repository-pack-store/v1"
	maxStoreEvents = 4096
	storeLimit     = 8 << 20
)

type storedPack struct {
	Payload   []byte `json:"signed_file"`
	Publisher string `json:"publisher"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Key       string `json:"key_sha256"`
}

type activationEvent struct {
	When      int64  `json:"when"`
	Operation string `json:"operation"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Key       string `json:"key_sha256"`
}

type packStore struct {
	Schema   string            `json:"schema"`
	Highest  int               `json:"highest_version"`
	Current  storedPack        `json:"current"`
	Previous storedPack        `json:"previous"`
	Events   []activationEvent `json:"audit"`
}

func readPackStore(path string, inputs []string) (packStore, error) {
	var s packStore

	err := readTrustedJSON(path, inputs, storeLimit, &s)
	if err != nil || s.Schema != storeSchema || len(s.Events) == 0 || len(s.Events) > maxStoreEvents {
		return s, errors.New("invalid or missing operator package store")
	}

	if !s.consistentHistory() {
		return s, errors.New("inconsistent package history")
	}

	return s, nil
}

// Replay the same version transitions as advance. A rollback restores the
// preceding signed package without lowering the historical maximum.
func (s *packStore) consistentHistory() bool {
	var (
		previous, current activationEvent
		highest           int
	)

	for _, e := range s.Events {
		if e.When <= 0 || !textmatch.LowerHex(e.SHA256, 2*sha256.Size) || !textmatch.LowerHex(e.Key, 2*sha256.Size) {
			return false
		}

		switch e.Operation {
		case "activate", "update":
			if e.Version <= highest {
				return false
			}

			highest = e.Version
		case "rollback":
			if e.Version >= current.Version || e.Version != previous.Version || e.SHA256 != previous.SHA256 || e.Key != previous.Key {
				return false
			}
		default:
			return false
		}

		previous, current = current, e
	}

	return highest == s.Highest && current.matches(s.Current) && previous.matches(s.Previous)
}

func (e activationEvent) matches(p storedPack) bool {
	return e.Version == p.Version && e.SHA256 == p.SHA256 && e.Key == p.Key
}

func (p *packSelection) selected(s storedPack) ([]byte, error) {
	if p.pin.Publisher != s.Publisher || p.keyHash != s.Key || p.pin.Version != 0 && p.pin.Version != s.Version || p.pin.SHA256 != "" && p.pin.SHA256 != s.SHA256 {
		return nil, errors.New("operator identity does not match stored package")
	}

	p.pin.Version, p.pin.SHA256 = s.Version, s.SHA256

	return s.Payload, nil
}

type storeCommand struct {
	packSelection
	previous, rotate, source, origin, checksum string
	network                                    bool
}

func managePack(ctx context.Context, args []string, w, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)

	var c storeCommand
	c.bind(fs)

	if args[0] != "audit" {
		fs.StringVar(&c.previous, "previous-sha256", "", "required current payload digest for replacement")
		fs.StringVar(&c.rotate, "rotate-from-key-sha256", "", "explicitly authorize replacement of this trusted PEM file digest")
	}

	if args[0] == "update" {
		fs.StringVar(&c.source, "source", "", "direct HTTPS package URL")
		fs.StringVar(&c.origin, "origin", "", "exact allowed HTTPS host")
		fs.StringVar(&c.checksum, flagDownloadSHA256, "", "expected checksum of the signed file")
		fs.BoolVar(&c.network, "allow-network", false, "allow this single bounded HTTPS download")
	}

	if err := parseFlags(fs, args[1:]); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 {
		return usageError(stderr, "unexpected positional argument")
	}

	if args[0] == "audit" {
		loaded, err := c.load(ctx, nil)
		if err != nil {
			return usageError(stderr, err.Error())
		}

		if writeStructured(w, "json", loaded.events) != nil {
			return 2
		}

		return 0
	}

	if err := c.change(ctx, args[0]); err != nil {
		return usageError(stderr, err.Error())
	}

	if writeStructured(w, "json", c.verified) != nil {
		return 2
	}

	return 0
}

func (c *storeCommand) download(ctx context.Context) ([]byte, error) {
	u, err := url.Parse(c.source)
	if err != nil || !c.network || u.Scheme != "https" || u.Host == "" || u.Host != c.origin || u.User != nil || u.Fragment != "" || len(c.checksum) != sha256.Size*2 {
		return nil, errors.New("update requires explicit network consent, exact HTTPS origin and download digest")
	}

	const downloadTimeout = 15 * time.Second

	opts := fetch.DefaultOptions()
	opts.Enabled = true
	opts.Timeout = downloadTimeout
	opts.MaxBytes = repopack.MaxBytes

	opts.ExpectedSHA256 = c.checksum
	if target, resolveErr := fetch.ResolveTarget(c.source, opts); resolveErr != nil || target.Kind != "https" {
		return nil, errors.New("a direct package URL is required")
	}

	payload, err := fetch.Get(ctx, c.source, opts)
	if err != nil {
		return nil, err
	}

	return payload.Data, nil
}

func (c *storeCommand) change(ctx context.Context, op string) error {
	inputs := []string{c.key}
	if c.file != "" {
		inputs = append(inputs, c.file)
	}

	name, err := output.Validate(c.store, inputs)
	if err != nil || name == "" {
		return errors.New("invalid package store path")
	}

	lock, err := output.Validate(name+repositoryLockSuffix, inputs)
	if err != nil || os.Mkdir(lock, repositoryLockMode) != nil {
		return errors.New("operator package store locked")
	}

	defer func() { _ = os.Remove(lock) }()

	key, err := readTrusted(c.key, nil, attestation.MaxTrustedKeyBytes)
	if err != nil {
		return err
	}

	c.keyHash = artifact.Hash(key)

	s := packStore{Schema: storeSchema}
	_, statErr := os.Lstat(name)

	create := errors.Is(statErr, os.ErrNotExist)
	if !create {
		s, err = readPackStore(name, nil)
		if err != nil {
			return err
		}
	}

	if err = c.advance(ctx, &s, op, key); err != nil {
		return err
	}

	data, err := json.Marshal(s)
	if err != nil || len(data) > storeLimit || len(s.Events) > maxStoreEvents {
		return errors.New("package history limit reached")
	}

	render := func(w io.Writer) error { _, err := w.Write(data); return err }
	if create {
		return output.CreateNew(ctx, name, render)
	}

	return output.Write(ctx, name, inputs, render)
}

func (c *storeCommand) advance(ctx context.Context, s *packStore, op string, key []byte) error {
	cur := s.Current
	if cur.SHA256 != c.previous || cur.Publisher != "" && cur.Publisher != c.pin.Publisher {
		return errors.New("expected current digest and publisher do not match")
	}

	if cur.Key != "" && cur.Key != c.keyHash {
		if c.rotate != cur.Key {
			return errors.New("explicit key rotation required")
		}
	} else if c.rotate != "" {
		return errors.New("unexpected key rotation")
	}

	var (
		data []byte
		err  error
	)

	switch op {
	case "update":
		data, err = c.download(ctx)
	case "rollback":
		if s.Previous.Version == 0 || c.pin.SHA256 == "" || c.pin.Version == 0 || s.Previous.Version >= cur.Version {
			return errors.New("rollback requires a pinned earlier archived version")
		}

		data, err = c.selected(s.Previous)
	default:
		data, err = readTrusted(c.file, nil, repopack.MaxBytes)
	}

	if err != nil {
		return err
	}

	now := time.Now()

	c.verified, err = repopack.Verify(ctx, data, key, c.pin, now)
	if err != nil {
		return err
	}

	if op != "rollback" && c.pin.Version <= s.Highest {
		return errors.New("version is not above the historical maximum")
	}

	s.Highest = max(s.Highest, c.pin.Version)
	s.Previous = cur
	s.Current = storedPack{data, c.pin.Publisher, c.pin.Version, c.pin.SHA256, c.keyHash}
	s.Events = append(s.Events, activationEvent{now.Unix(), op, c.pin.Version, c.pin.SHA256, c.keyHash})

	return nil
}
