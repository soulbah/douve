package transport

import (
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	procThreadAttributeJobList = 0x0002000d
	jobTerminationCode         = 0xd0
)

type process struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	handle windows.Handle
	job    windows.Handle
	grace  time.Duration
}

type jobAccounting struct {
	totalUserTime, totalKernelTime, periodUserTime, periodKernelTime               int64
	totalPageFaultCount, totalProcesses, activeProcesses, totalTerminatedProcesses uint32
}

func startProcess(executable string, args, env []string, grace time.Duration) (_ *process, resultErr error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			_ = windows.CloseHandle(job)
		}
	}()
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}

	childIn, stdin, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer childIn.Close()
	defer func() {
		if resultErr != nil {
			_ = stdin.Close()
		}
	}()
	stdout, childOut, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer childOut.Close()
	defer func() {
		if resultErr != nil {
			_ = stdout.Close()
		}
	}()
	stderr, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	defer stderr.Close()

	current := windows.CurrentProcess()
	files := []*os.File{childIn, childOut, stderr}
	handles := make([]windows.Handle, len(files))
	for i, file := range files {
		if err = windows.DuplicateHandle(current, windows.Handle(file.Fd()), current, &handles[i], 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			for _, handle := range handles[:i] {
				_ = windows.CloseHandle(handle)
			}
			return nil, err
		}
	}
	defer func() {
		for _, handle := range handles {
			_ = windows.CloseHandle(handle)
		}
	}()
	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attributes.Delete()
	if err = attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, err
	}
	if err = attributes.Update(procThreadAttributeJobList, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return nil, err
	}
	startup := windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES,
			StdInput: handles[0], StdOutput: handles[1], StdErr: handles[2],
		},
		ProcThreadAttributeList: attributes.List(),
	}
	app, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return nil, err
	}
	command := []string{syscall.EscapeArg(executable)}
	for _, arg := range args {
		command = append(command, syscall.EscapeArg(arg))
	}
	commandLine, err := windows.UTF16FromString(strings.Join(command, " "))
	if err != nil {
		return nil, err
	}
	env = append([]string(nil), env...)
	sort.Slice(env, func(i, j int) bool { return strings.ToUpper(env[i]) < strings.ToUpper(env[j]) })
	var block []uint16
	for _, value := range env {
		entry, err := windows.UTF16FromString(value)
		if err != nil {
			return nil, err
		}
		block = append(block, entry...)
	}
	block = append(block, 0)
	var info windows.ProcessInformation
	err = windows.CreateProcess(app, &commandLine[0], nil, nil, true,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT,
		&block[0], nil, &startup.StartupInfo, &info)
	if err != nil {
		return nil, err
	}
	_ = windows.CloseHandle(info.Thread)
	return &process{stdin: stdin, stdout: stdout, handle: info.Process, job: job, grace: grace}, nil
}

func (p *process) close() error {
	defer windows.CloseHandle(p.handle)
	defer windows.CloseHandle(p.job)
	stdinErr := p.stdin.Close()
	time.Sleep(p.grace)
	termErr := windows.TerminateJobObject(p.job, jobTerminationCode)
	event, waitErr := windows.WaitForSingleObject(p.handle, uint32(p.grace.Milliseconds()))
	var code uint32
	exitErr := windows.GetExitCodeProcess(p.handle, &code)
	deadline := time.Now().Add(p.grace)
	var accounting jobAccounting
	var jobErr error
	for {
		jobErr = windows.QueryInformationJobObject(p.job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
		if jobErr != nil || accounting.activeProcesses == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = p.stdout.Close()
	if stdinErr != nil || termErr != nil || waitErr != nil || event != windows.WAIT_OBJECT_0 || exitErr != nil || jobErr != nil || accounting.activeProcesses != 0 || (code != 0 && code != jobTerminationCode) {
		return ErrProcess
	}
	return nil
}
