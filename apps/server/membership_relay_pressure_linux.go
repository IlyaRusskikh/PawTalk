package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func readRelayPressureCounters(paths []string) (relayPressureCounters, error) {
	var counters relayPressureCounters
	if err := readRelayCPUCounters(&counters); err != nil {
		return counters, err
	}
	if err := readRelayMemoryCounters(&counters); err != nil {
		return counters, err
	}
	if err := readRelayCgroupMemoryPressure(&counters); err != nil {
		return counters, err
	}
	for index, path := range paths {
		var disk unix.Statfs_t
		if err := unix.Statfs(path, &disk); err != nil {
			return counters, err
		}
		free, err := relayLinuxDiskFree(disk)
		if err != nil {
			return counters, err
		}
		if index == 0 || free < counters.diskFree {
			counters.diskFree = free
		}
	}
	return counters, nil
}

func relayLinuxDiskFree(disk unix.Statfs_t) (uint64, error) {
	if disk.Bsize <= 0 || disk.Bavail > ^uint64(0)/uint64(disk.Bsize) {
		return 0, errRelayResourcePressure
	}
	return disk.Bavail * uint64(disk.Bsize), nil
}

func (lease *relayPayloadLease) attachmentPressureProbe() (func() (uint64, error), error) {
	return func() (uint64, error) {
		lease.mu.RLock()
		if lease.attachments == nil {
			lease.mu.RUnlock()
			return 0, errRelayResourcePressure
		}
		fd, err := unix.FcntlInt(lease.attachments.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		lease.mu.RUnlock()
		if err != nil {
			return 0, err
		}
		defer unix.Close(fd)
		var disk unix.Statfs_t
		if err := unix.Fstatfs(fd, &disk); err != nil {
			return 0, err
		}
		return relayLinuxDiskFree(disk)
	}, nil
}

func readRelayCPUCounters(counters *relayPressureCounters) error {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return errRelayResourcePressure
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 9 || fields[0] != "cpu" {
		return errRelayResourcePressure
	}
	for i, field := range fields[1:9] {
		ticks, err := strconv.ParseUint(field, 10, 64)
		if err != nil || ^uint64(0)-counters.cpuTotal < ticks {
			return errRelayResourcePressure
		}
		counters.cpuTotal += ticks
		// Exclude guest fields from the total since user/nice include them.
		if i == 3 || i == 4 {
			counters.cpuIdle += ticks
		}
	}
	return nil
}

func readRelayMemoryCounters(counters *relayPressureCounters) error {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	var hasAvailable bool
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), ":")
		if !found || (key != "MemTotal" && key != "MemAvailable") {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			return errRelayResourcePressure
		}
		// The ratio uses the same units on both sides.
		number, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return err
		}
		if key == "MemTotal" {
			counters.memoryTotal = number
		} else {
			counters.memoryFree = number
			hasAvailable = true
		}
		if counters.memoryTotal > 0 && hasAvailable {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errRelayResourcePressure
}
