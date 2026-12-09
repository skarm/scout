package fetch

import (
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func runGitFetch(command *exec.Cmd, options Options) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fail(codeGitResourceLimits)
	}
	defer func() { _ = windows.CloseHandle(job) }()

	const jobTimeUnit = 100 * time.Nanosecond

	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags:          windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_JOB_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_TIME,
			PerJobUserTimeLimit: max(1, int64(options.Timeout/jobTimeUnit)),
		},
		JobMemoryLimit: gitProcessMemory,
	}

	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))) //nolint:gosec // Win32 takes a pointer to the limits structure.
	if err != nil {
		return fail(codeGitResourceLimits)
	}

	// Start suspended so Git cannot process input before joining the job.
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}

	command.Cancel = func() error {
		_ = windows.TerminateJobObject(job, 1)
		// Also cover cancellation before the suspended process joins the job.
		return command.Process.Kill()
	}

	if err := command.Start(); err != nil {
		return err
	}

	if err := startGitJob(job, uint32(command.Process.Pid)); err != nil { //nolint:gosec // Windows process IDs are uint32 values.
		_ = command.Process.Kill()
		_ = command.Wait()

		return fail(codeGitResourceLimits)
	}

	return command.Wait()
}

func startGitJob(job windows.Handle, pid uint32) error {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(process) }()

	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		return err
	}

	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(snapshot) }()

	// A newly created suspended process has only its primary thread.
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}

	err = windows.Thread32First(snapshot, &entry)
	for ; err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}

		thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if err != nil {
			return err
		}

		defer func() { _ = windows.CloseHandle(thread) }()

		_, err = windows.ResumeThread(thread)

		return err
	}

	return err
}
