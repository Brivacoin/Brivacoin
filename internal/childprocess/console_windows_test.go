package childprocess

import (
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// The GUI spawns console-subsystem Tor binaries. A hidden startup window
// alone can still create a console; CREATE_NO_WINDOW prevents its creation.
func TestHideConsolePreservesProcessOptions(t *testing.T) {
	cmd := exec.Command("tor.exe")
	HideConsole(cmd)
	if cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatal("Tor launch would create a Windows console")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	HideConsole(cmd)
	want := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW)
	if got := cmd.SysProcAttr.CreationFlags; got != want {
		t.Fatalf("process creation flags = %#x, want %#x", got, want)
	}
}
