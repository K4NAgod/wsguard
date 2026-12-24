package main

import (
	"syscall"
	"time"
	"unsafe"
)

// cpuTime returns the CPU time this process has used, kernel time included.
func cpuTime() time.Duration {
	var created, exited, kernel, user syscall.Filetime
	h, err := syscall.GetCurrentProcess()
	if err != nil || syscall.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return 0
	}
	ticks := func(f syscall.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration((ticks(kernel) + ticks(user)) * 100)
}

var queryPerformanceCounter, performanceFrequency = func() (*syscall.LazyProc, int64) {
	k := syscall.NewLazyDLL("kernel32.dll")
	var f int64
	k.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&f)))
	return k.NewProc("QueryPerformanceCounter"), f
}()

// preciseTime is a monotonic clock. time.Now only advances every 0.5 ms or so on
// Windows, which is longer than a loopback round trip.
func preciseTime() time.Duration {
	var c int64
	queryPerformanceCounter.Call(uintptr(unsafe.Pointer(&c)))
	return time.Duration(float64(c) / float64(performanceFrequency) * 1e9)
}
