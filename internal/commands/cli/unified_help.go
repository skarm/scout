package cli

import (
	"fmt"
	"io"
	"strings"
)

func writeTextError(w io.Writer, s string) int { _, _ = fmt.Fprintln(w, s); return 2 }

func helpMatch(topic, key string) bool {
	switch topic {
	case flagHelpAll:
		return true
	case "output":
		return key == flagOutput || key == flagReport || key == flagFormat || key == flagPretty
	case "limits":
		return strings.HasPrefix(key, "max-") || strings.HasPrefix(key, "per-target-") || key == flagTimeout || key == flagParserTimeout
	case "security":
		return strings.HasPrefix(key, "allow-") || key == flagFailOn || key == flagScope
	case "extraction":
		return strings.HasPrefix(key, "extract-")
	case flagHelp:
		switch key {
		case flagRepo, flagFiles, flagChanges, flagConfig, flagProfile, flagFormat, flagReport, flagOutput, flagTimeout, flagWorkers, flagChecks, flagFailOn, flagStdin, flagState, flagSaveCandidate, flagShowConfig, flagPRHead:
			return true
		}
	}

	return false
}
