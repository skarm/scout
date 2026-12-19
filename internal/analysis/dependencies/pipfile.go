package dependencies

import (
	"strings"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

type pipfileIndex struct {
	public  bool
	urlHash string
}

type pipfileIndexes struct {
	byName map[string]pipfileIndex
	first  pipfileIndex
	valid  bool
}

// Missing provenance retains declaration semantics, as with other manifests.
// Explicit indexes must resolve through the captured source list; an invalid or
// ambiguous list must never identify a private fork as a public PyPI package.
func pipfileSources(sources *jsonconfig.Node) pipfileIndexes {
	if sources == nil {
		return pipfileIndexes{first: pipfileIndex{public: true}, valid: true}
	}

	if sources.Kind != jsonconfig.KindArray || len(sources.Elements) == 0 {
		return pipfileIndexes{}
	}

	indexes := pipfileIndexes{byName: make(map[string]pipfileIndex, len(sources.Elements))}
	for i, source := range sources.Elements {
		name, named := source.Get("name").Text()

		address, addressed := source.Get("url").Text()
		if _, duplicate := indexes.byName[name]; duplicate || !named || name == "" || !addressed || address == "" {
			return pipfileIndexes{}
		}

		index := pipfileIndex{public: publicPythonRegistry(address), urlHash: artifact.Hash([]byte(address))}

		indexes.byName[name] = index
		if i == 0 {
			indexes.first = index
		}
	}

	indexes.valid = true

	return indexes
}

func (indexes pipfileIndexes) selected(declaration *jsonconfig.Node) pipfileIndex {
	// Direct references do not use a package index.
	if declaration.Get("git") != nil || declaration.Get("path") != nil || declaration.Get("file") != nil {
		return pipfileIndex{}
	}

	index := declaration.Get("index")
	if index == nil {
		return indexes.first
	}

	name, _ := index.Text()

	return indexes.byName[name]
}

func (indexes pipfileIndexes) lockSpec(declaration *jsonconfig.Node, version string) string {
	spec := pythonDependencySpec(declaration, version)
	if hash := indexes.selected(declaration).urlHash; hash != "" {
		spec += "\x00" + hash
	}

	return spec
}

func pipfileExactVersion(declaration *jsonconfig.Node, version string, indexes pipfileIndexes) bool {
	return indexes.selected(declaration).public && declaration.Get("markers") == nil &&
		strings.HasPrefix(version, "==") && exactPyVersion.MatchString(strings.TrimPrefix(version, "=="))
}

func publicPythonRegistry(address string) bool {
	return address == "https://pypi.org/simple" || address == "https://pypi.org/simple/"
}
