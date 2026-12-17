package cli

import (
	"fmt"
	"io"
	"strings"
)

func writeTextError(w io.Writer, s string) int { _, _ = fmt.Fprintln(w, s); return 2 }

func helpMatch(topic, key string) bool {
	switch topic {
	case "help-all":
		return true
	case "output":
		return key == flagOutput || key == flagReport || key == flagFormat || key == "pretty"
	case "limits":
		return strings.HasPrefix(key, "max-") || strings.HasPrefix(key, "per-target-") || key == flagTimeout || key == flagParserTimeout
	case "security":
		return strings.HasPrefix(key, "allow-") || key == flagFailOn || key == flagScope
	case "extraction":
		return strings.HasPrefix(key, "extract-")
	case "help":
		switch key {
		case "repo", "files", "changes", flagConfig, flagProfile, flagFormat, flagReport, flagOutput, flagTimeout, flagWorkers, flagChecks, flagFailOn, flagStdin, "state", "save-candidate", "show-config", flagPRHead:
			return true
		}
	}

	return false
}
