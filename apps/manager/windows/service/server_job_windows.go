package main

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PROC_THREAD_ATTRIBUTE_JOB_LIST in the Windows SDK. The child is assigned
// before its controller can start Server or any other descendant.
const windowsServerJobListAttribute = 0x0002000d

func runWindowsServerJobCommand(ctx context.Context, command *exec.Cmd, job windows.Handle) error {
	return runWindowsServerJobCommandObserved(ctx, command, job, nil)
}

func runWindowsServerJobCommandObserved(ctx context.Context, command *exec.Cmd, job windows.Handle, onStart func(windows.Handle)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	exe, err := windows.UTF16PtrFromString(command.Path)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(command.Args))
	if err != nil {
		return err
	}
	var directory *uint16
	if command.Dir != "" {
		directory, err = windows.UTF16PtrFromString(command.Dir)
		if err != nil {
			return err
		}
	}
	var environment []uint16
	for _, value := range command.Environ() {
		entry, err := windows.UTF16FromString(value)
		if err != nil {
			return err
		}
		environment = append(environment, entry...)
	}
	if len(environment) == 0 {
		environment = append(environment, 0)
	}
	environment = append(environment, 0)

	inherit := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	nul, err := windows.CreateFile(wide("NUL"), windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, &inherit, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(nul)
	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return err
	}
	defer attributes.Delete()
	if err := attributes.Update(windowsServerJobListAttribute, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return err
	}
	handles := []windows.Handle{nul}
	if command.SysProcAttr != nil {
		for _, inherited := range command.SysProcAttr.AdditionalInheritedHandles {
			handle := windows.Handle(inherited)
			if handle == 0 || handle == windows.InvalidHandle {
				return errWindowsRelayCommunityRecovery
			}
			handles = append(handles, handle)
		}
	}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]),
		uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return err
	}
	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	startup.ShowWindow = windows.SW_HIDE
	startup.StdInput, startup.StdOutput, startup.StdErr = nul, nul, nul
	var process windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW)
	if err := ctx.Err(); err != nil {
		return err
	}
	err = windows.CreateProcess(exe, line, nil, nil, true, flags, &environment[0], directory, &startup.StartupInfo, &process)
	runtime.KeepAlive(environment)
	runtime.KeepAlive(job)
	runtime.KeepAlive(handles)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process.Process)
	windows.CloseHandle(process.Thread)
	if onStart != nil {
		onStart(process.Process)
	}

	for {
		state, err := windows.WaitForSingleObject(process.Process, 100)
		if err != nil {
			return err
		}
		switch state {
		case windows.WAIT_OBJECT_0:
			var code uint32
			if err := windows.GetExitCodeProcess(process.Process, &code); err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("Server controller exited with status %d", code)
			}
			return nil
		case uint32(windows.WAIT_TIMEOUT):
			if err := ctx.Err(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected Server process wait status %d", state)
		}
	}
}

func windowsServerJobActiveProcesses(job windows.Handle) (uint32, error) {
	// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION from winnt.h.
	var accounting struct {
		times                                     [4]int64
		pageFaults, processes, active, terminated uint32
	}
	err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
	return accounting.active, err
}

func drainWindowsServerJob(job windows.Handle, timeout time.Duration) error {
	active, err := windowsServerJobActiveProcesses(job)
	if err != nil || active == 0 {
		return err
	}
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		active, err := windowsServerJobActiveProcesses(job)
		if err != nil || active == 0 {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("Server Job did not drain (%d processes remaining)", active)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
