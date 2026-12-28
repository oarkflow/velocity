//go:build !unix

package wasmactivity

import "os/exec"

func setProcessGroup(cmd *exec.Cmd) {}
func killProcessGroup(pid int)      {}
