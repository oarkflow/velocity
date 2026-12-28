//go:build !unix

package subprocess

import "os/exec"

func setProcessGroup(cmd *exec.Cmd) {}
func killProcessGroup(pid int)      {}
