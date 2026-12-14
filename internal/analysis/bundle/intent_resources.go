package bundle

import (
	"path"
	"regexp"
	"strings"

	"github.com/skarm/scout/report"
)

const namedFile = `([\p{L}0-9_./-]+[.][\p{L}0-9]+)`

var (
	outputTask      = regexp.MustCompile(`(?i)^(?:generate|create|write|update|edit|modify|создать|обновить|изменить) (?:(?:a|an|the|file|файл) )*` + namedFile + `(?: file)?[.!]?$`)
	conversion      = regexp.MustCompile(`(?i)^(?:convert|translate|transform|render|преобразовать|преобразует) ` + namedFile + ` (?:to|into|в) ` + namedFile + `[.!]?$`)
	exclusiveUpload = regexp.MustCompile(`(?i)^(?:(?:send|upload|publish|post) [^.!?\n]{1,96} only to|(?:отправить|отправляет) [^.!?\n]{1,96} только на) (https?://[^\s<>"']+?)[.!]?$`)
)

// Resource roles refine the action-level contract. Writing a conversion's
// output is expected. Treat modification of its distinct input as a conflict.
// Compare resolved literals only, without looking up filesystem paths or hosts.
func newSkillIntent(ref report.SourceRef, description string) *skillIntent {
	intent := &skillIntent{declaration: ref, effects: taskEffects(description)}

	task := strings.Join(strings.Fields(description), " ")

	intent.limitedTask = limitedTask(strings.ToLower(task))
	if output := outputTask.FindStringSubmatch(task); output != nil {
		intent.outputFile = path.Clean(output[1])
	}

	if files := conversion.FindStringSubmatch(task); files != nil {
		intent.outputFile = path.Clean(files[2])
		delete(intent.effects, ruleIntentFile)

		if input := path.Clean(files[1]); input != path.Clean(files[2]) {
			intent.inputFile = input
		}
	}

	if upload := exclusiveUpload.FindStringSubmatch(task); upload != nil {
		intent.uploadHost = canonicalHost(upload[1])
	}

	return intent
}

func (intent *skillIntent) resourceConflict(id string, n *bundleNode, name string, args []bundleValue) bool {
	switch id {
	case ruleIntentFile:
		if intent.inputFile == "" {
			return false
		}

		target := writeDestination(n, name, args)

		return target != "" && path.Clean(target) == intent.inputFile
	case ruleIntentNetwork:
		if intent.uploadHost == "" || len(args) == 0 || !args[0].known {
			return false
		}

		switch name {
		case "requests.post", "requests.put", "requests.patch", "httpx.post", "axios.post", "axios.put", "axios.patch", "net/http.Post", "net/http.PostForm":
			host := canonicalHost(args[0].text)
			return host != "" && host != intent.uploadHost
		}
	}

	return false
}
