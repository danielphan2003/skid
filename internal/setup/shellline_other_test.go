//go:build !windows

package setup

import "os/exec"

// shellLine runs a command line through sh, as a program with a shell would.
func shellLine(line string) *exec.Cmd {
	return exec.Command("sh", "-c", line)
}
