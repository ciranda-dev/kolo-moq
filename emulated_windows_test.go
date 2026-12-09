package kolomoq

import (
	"debug/pe"
	"runtime"

	"golang.org/x/sys/windows"
)

// emulated reports an x64 build running under the x64 emulation of Windows on Arm.
func emulated() bool {
	var process, native uint16
	err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native)
	return err == nil && runtime.GOARCH == "amd64" && native == pe.IMAGE_FILE_MACHINE_ARM64
}
