//go:build !windows

package childprocess

import "os/exec"

func HideConsole(cmd *exec.Cmd) {}
