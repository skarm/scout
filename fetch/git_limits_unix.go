//go:build darwin || linux

package fetch

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Set limits before exec so they apply to Git and its helpers from startup.
// The shell receives only a fixed program, numeric limits and separate argv.
const gitLimitScript = `
limit() {
	current=$(ulimit -S "$1") || exit 125
	value=$2
	if [ "$current" != unlimited ] && [ "$current" -lt "$value" ]; then
		value=$current
	fi
	ulimit "$1" "$value" || exit 125
}
limit -t "$1"
limit -f "$2"
if [ "$3" != 0 ]; then limit -v "$3"; fi
shift 3
exec "$@"
`

func runGitFetch(command *exec.Cmd, options Options) error {
	const (
		scratchOverhead = 1 << 20
		fileBlockBytes  = 512
	)

	cpuSeconds := int64((options.Timeout + time.Second - 1) / time.Second)
	fileBlocks := (2*options.MaxBytes + scratchOverhead + fileBlockBytes - 1) / fileBlockBytes
	addressKiB := 0
	// macOS does not support setting an address-space limit on all supported
	// hardware. Git's allocation and cache limits also apply there.
	if runtime.GOOS == "linux" {
		addressKiB = gitProcessMemory / 1024
	}

	command.Args = append([]string{
		"/bin/sh", "-c", gitLimitScript, "scout-git",
		strconv.FormatInt(cpuSeconds, 10), strconv.FormatInt(fileBlocks, 10), strconv.Itoa(addressKiB),
	}, command.Args...)
	command.Path = "/bin/sh"
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		err := unix.Kill(-command.Process.Pid, unix.SIGKILL)
		if errors.Is(err, unix.ESRCH) {
			return os.ErrProcessDone
		}

		return err
	}

	err := command.Run()
	if status, ok := errors.AsType[*exec.ExitError](err); ok && status.ExitCode() == 125 {
		return fail(codeGitResourceLimits)
	}

	return err
}
