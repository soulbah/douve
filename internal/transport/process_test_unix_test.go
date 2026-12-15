//go:build !windows

package transport

import (
	"errors"
	"os/signal"
	"syscall"
)

func ignoreTermination() {
	signal.Ignore(syscall.SIGTERM)
}

func processGone(pid int) error {
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("process is still running")
}
