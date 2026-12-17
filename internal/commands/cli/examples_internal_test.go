//go:build coreonly && clicheck

package cli

import (
	"encoding/json"
	"maps"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"go.yaml.in/yaml/v4"
	"mvdan.cc/sh/v3/syntax"
)

// Parse examples as data. Never evaluate shell expansions or execute Markdown.
func TestCLIContractGuides(t *testing.T) {
	cliSchema := contractSchema(t, "cli", "")
	configSchema := contractSchema(t, "config", "")
	catalog := commands(t.Context())
	fences := regexp.MustCompile("(?ms)^```(sh|bash|json|yaml)\\n(.*?)^```[ \\t]*$")
	for _, base := range []string{"README", "docs/reference/cli", "docs/user/usage", "docs/user/repository"} {
		for _, suffix := range []string{".md", ".ru.md"} {
			file := base + suffix
			t.Run(file, func(t *testing.T) {
				count := 0
				for _, block := range fences.FindAllStringSubmatch(string(contractFile(t, file)), -1) {
					body := block[2]
					switch block[1] {
					case "sh", "bash":
						parsed, err := syntax.NewParser().Parse(strings.NewReader(body), file)
						if err != nil {
							t.Fatal(err)
						}
						syntax.Walk(parsed, func(node syntax.Node) bool {
							call, ok := node.(*syntax.CallExpr)
							if !ok || len(call.Args) == 0 || call.Args[0].Lit() != "scout" {
								return true
							}
							count++
							var args []string
							for _, word := range call.Args[1:] {
								args = append(args, strings.Trim(body[word.Pos().Offset():word.End().Offset()], "'\""))
							}
							t.Run(strings.Join(args, " "), func(t *testing.T) { checkDocumentedOptions(t, cliSchema, catalog, args) })
							return true
						})
					case "json", "yaml":
						if base != "docs/reference/cli" {
							continue
						}
						data := []byte(body)
						var input object
						if block[1] == "yaml" {
							if err := yaml.Unmarshal(data, &input); err != nil {
								t.Fatal(err)
							}
							encoded, err := json.Marshal(input)
							if err != nil {
								t.Fatal(err)
							}
							data = encoded
						}
						if err := json.Unmarshal(data, &input); err != nil {
							t.Fatal(err)
						}
						if _, ok := input["command"]; ok {
							if err := cliSchema.Validate(input); err != nil {
								t.Fatal(err)
							}
						} else {
							verifyOperatorExample(t, configSchema, file, data, true)
						}
					}
				}
				if count == 0 {
					t.Fatal("no scout commands found")
				}
			})
		}
	}
}

func checkDocumentedOptions(t *testing.T, schema *jsonschema.Schema, c catalog, args []string) {
	t.Helper()
	if len(args) == 1 && args[0] == "-h" {
		return
	}
	cmd, matched := matchCommand(args)
	if matched == 0 {
		t.Fatal("unknown command")
	}
	name, rest := cmd.name, args[matched:]
	r := c[name]
	if repo, ok := c[name+" --repo"]; ok {
		r = maps.Clone(repo)
		maps.Copy(r, c[name])
	}
	// Pack inspection allows the file before its verification options.
	if name == "pack inspect" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		rest = rest[1:]
	}
	tokens, err := r.tokens(rest)
	if err != nil {
		t.Fatal(err)
	}
	if hasRepo(tokens) {
		name += " --repo"
	}
	opts := object{}
options:
	for index, token := range tokens {
		switch token.name {
		case "":
			if token.raw == "--" {
				if name == "discover" {
					scan := []string{"scan"}
					for _, arg := range tokens[index+1:] {
						scan = append(scan, arg.raw)
					}
					checkDocumentedOptions(t, schema, c, scan)
				}
				break options
			}
			if strings.HasPrefix(token.raw, "-") && token.raw != "-" {
				t.Errorf("unparsed option %s", token.raw)
			}
			continue
		case "help", "help-all", "repo":
			continue
		}

		o, ok := c[name][token.name]
		if !ok {
			t.Fatalf("unknown option %s for %s", token.name, name)
		}
		_, raw, _ := strings.Cut(token.raw, "=")
		if err := o.validate(raw); err != nil {
			t.Fatal(err)
		}
		var value any = raw
		switch o.kind {
		case "boolean":
			value, err = strconv.ParseBool(raw)
		case "integer":
			value, err = strconv.ParseInt(raw, 0, 64)
		}
		if err != nil {
			t.Fatal(err)
		}
		if o.repeat {
			prior, _ := opts[o.name].([]any)
			prior = append(prior, value)
			value = prior
		}
		opts[o.name] = value
	}
	if err := schema.Validate(object{"command": name, "options": opts}); err != nil {
		t.Fatalf("%s %v: %.500v", name, opts, err)
	}
}

func TestCLIContractRepositoryReference(t *testing.T) {
	catalog := commands(t.Context())
	inline := regexp.MustCompile("`scout ([^`\n]+)`")
	for _, file := range []string{"docs/reference/repository.md", "docs/reference/repository.ru.md"} {
		refs := inline.FindAllStringSubmatch(string(contractFile(t, file)), -1)
		if len(refs) == 0 {
			t.Errorf("%s: missing command references", file)
		}
		for _, ref := range refs {
			if _, ok := catalog[ref[1]]; !ok {
				t.Errorf("%s: unknown command %s", file, ref[0])
			}
		}
	}
}
