package setup

import (
	"os/exec"
	"syscall"
)

// shellLine runs a command line the way a Windows program does with a shell:
// through cmd.exe, handing it the line unmodified (Go would re-quote an
// argument that contains double quotes).
func shellLine(line string) *exec.Cmd {
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c "` + line + `"`}
	return cmd
}
