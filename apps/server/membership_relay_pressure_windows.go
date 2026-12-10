package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	relayPressureKernel             = windows.NewLazySystemDLL("kernel32.dll")
	relayPressureGetSystemTimes     = relayPressureKernel.NewProc("GetSystemTimes")
	relayPressureGlobalMemoryStatus = relayPressureKernel.NewProc("GlobalMemoryStatusEx")
)

type relayWindowsMemoryStatus struct {
	length, load                                                                uint32
	physicalTotal, physicalAvailable, pageFileTotal                             uint64
	pageFileAvailable, virtualTotal, virtualAvailable, virtualExtendedAvailable uint64
}

func readRelayPressureCounters(paths []string) (relayPressureCounters, error) {
	var counters relayPressureCounters
	for index, path := range paths {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return counters, err
		}
		var free uint64
		if err := windows.GetDiskFreeSpaceEx(name, &free, nil, nil); err != nil {
			return counters, err
		}
		if index == 0 || free < counters.diskFree {
			counters.diskFree = free
		}
	}
	counters.diskMeasured = len(paths) > 0
	var idle, kernel, user windows.Filetime
	result, _, err := relayPressureGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if result == 0 {
		return counters, err
	}
	filetime := func(value windows.Filetime) uint64 {
		return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
	}
	kernelTime, userTime := filetime(kernel), filetime(user)
	if ^uint64(0)-kernelTime < userTime {
		return counters, errRelayResourcePressure
	}
	// Windows includes idle time in kernel time.
	counters.cpuTotal, counters.cpuIdle = kernelTime+userTime, filetime(idle)
	var memory relayWindowsMemoryStatus
	memory.length = uint32(unsafe.Sizeof(memory))
	result, _, err = relayPressureGlobalMemoryStatus.Call(uintptr(unsafe.Pointer(&memory)))
	if result == 0 {
		return counters, err
	}
	counters.memoryTotal, counters.memoryFree = memory.physicalTotal, memory.physicalAvailable
	return counters, nil
}

func (lease *windowsRelayAttachmentLease) attachmentPressureProbe() (func() (uint64, error), error) {
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	if lease.directory == 0 {
		return nil, errRelayResourcePressure
	}
	// This pinned, local directory cannot be moved while the lease is alive.
	// Use its path only for the read-only volume counter.
	name := make([]uint16, 32768)
	length, err := windows.GetFinalPathNameByHandle(lease.directory, &name[0], uint32(len(name)), 0)
	if err != nil || length == 0 || length >= uint32(len(name)) {
		return nil, errRelayResourcePressure
	}
	return func() (uint64, error) {
		var free uint64
		err := windows.GetDiskFreeSpaceEx(&name[0], &free, nil, nil)
		return free, err
	}, nil
}
