//go:build !darwin && !linux && !windows

package fetch

import "os/exec"

func runGitFetch(command *exec.Cmd, _ Options) error {
	return command.Run()
}
