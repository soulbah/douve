//go:build !windows

package transport

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	grace  time.Duration
}

func startProcess(executable string, args, env []string, grace time.Duration) (*process, error) {
	cmd := exec.Command(executable, args...)
	cmd.Env = env
	cmd.WaitDelay = grace
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}
	return &process{cmd: cmd, stdin: stdin, stdout: stdout, grace: grace}, nil
}

func (p *process) close() error {
	stdinErr := p.stdin.Close()
	// Keep the direct child unreaped until after group cleanup so its process
	// group ID cannot be reused for an unrelated process.
	time.Sleep(p.grace)
	termErr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	time.Sleep(p.grace)
	killErr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	timer := time.NewTimer(p.grace)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		_ = p.stdout.Close()
		return ErrProcess
	}
	_ = p.stdout.Close()
	if stdinErr != nil || !acceptableSignalError(termErr) || !acceptableSignalError(killErr) {
		return ErrProcess
	}
	// On macOS, signaling a group containing only an exited child can return
	// EPERM. After reaping, a non-mutating probe must confirm the group is gone.
	if (errors.Is(termErr, syscall.EPERM) || errors.Is(killErr, syscall.EPERM)) &&
		!errors.Is(syscall.Kill(-p.cmd.Process.Pid, 0), syscall.ESRCH) {
		return ErrProcess
	}
	if waitErr != nil {
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) {
			return ErrProcess
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || (status.Signal() != syscall.SIGTERM && status.Signal() != syscall.SIGKILL) {
			return ErrProcess
		}
	}
	return nil
}

func acceptableSignalError(err error) bool {
	return err == nil || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EPERM)
}
