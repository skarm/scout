package cli

const (
	flagAgent       = "agent"
	flagConfig      = "config"
	flagDryRun      = "dry-run"
	flagEnvironment = "environment"
	flagFormat      = "format"
	flagHelp        = "help"
	flagKind        = "kind"
	flagMaxBytes    = "max-bytes"
	flagOSVCache    = "osv-cache"
	flagOutput      = "output"
	flagReport      = "report"
	flagReview      = "review"
	flagSnapshot    = "snapshot"
	flagStdin       = "stdin"
	flagVersion     = "version"
)

func shortFlagName(name string) string {
	switch name {
	case flagAgent:
		return "-a"
	case flagEnvironment:
		return "-E"
	case flagGit:
		return "-G"
	case "repo":
		return "-R"
	case "files":
		return "-A"
	case flagBaseline:
		return "-b"
	case flagConfig:
		return "-c"
	case flagDryRun:
		return "-d"
	case flagFormat:
		return "-f"
	case flagHelp:
		return "-h"
	case flagKind:
		return "-k"
	case flagOutput:
		return "-o"
	case flagProfile:
		return "-p"
	case flagReport:
		return "-r"
	case flagSnapshot:
		return "-s"
	case flagStdin:
		return "-i"
	case flagTimeout:
		return "-t"
	case flagVersion:
		return "-v"
	case flagWorkers:
		return "-w"
	case flagYARA:
		return "-y"
	}

	return ""
}
