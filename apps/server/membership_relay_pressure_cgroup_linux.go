package main

import (
	"bufio"
	"errors"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	relayCgroupMembershipPath = "/proc/self/cgroup"
	relayCgroupMountInfoPath  = "/proc/self/mountinfo"
	relayCgroupProcBound      = 1 << 20
	relayCgroupScalarBound    = 64
	relayCgroupMaxDepth       = 64
	relayCgroupResolve        = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV
)

type relayCgroupMount struct {
	id          uint64
	root, point string
}

// Select the highest usage ratio from host RAM and the visible unified memory
// hierarchy. The existing policy then applies its ordinary thresholds to that
// ratio. Private cgroup namespaces can hide ancestors of the mounted root.
func readRelayCgroupMemoryPressure(counters *relayPressureCounters) error {
	if counters.memoryTotal == 0 || counters.memoryFree > counters.memoryTotal {
		return errRelayResourcePressure
	}
	member, err := relayReadCgroupMembership()
	if err != nil || member == "" {
		return err
	}
	info, err := relayReadCgroupProc(relayCgroupMountInfoPath)
	if err != nil {
		return errRelayResourcePressure
	}
	mount, err := relayFindCgroupMount(info, member)
	if err != nil {
		return err
	}
	root, err := relayOpenCgroupMount(mount)
	if err != nil {
		return err
	}
	defer unix.Close(root)

	relative, err := filepath.Rel(mount.root, member)
	if err != nil {
		return errRelayResourcePressure
	}
	if err := relayReadCgroupHierarchy(root, relative, os.Getpid(), counters); err != nil {
		return err
	}
	if current, err := relayReadCgroupMembership(); err != nil || member != current {
		return errRelayResourcePressure
	}
	return nil
}

func relayReadCgroupProc(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return relayReadCgroupBounded(file, relayCgroupProcBound)
}

func relayReadCgroupBounded(reader io.Reader, limit int64) (string, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit {
		return "", errRelayResourcePressure
	}
	return string(data), nil
}

func relayReadCgroupMembership() (string, error) {
	info, err := relayReadCgroupProc(relayCgroupMembershipPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil // Kernels built without cgroups have only host counters.
	}
	if err != nil {
		return "", errRelayResourcePressure
	}
	return relayParseCgroupMembership(info)
}

func relayParseCgroupMembership(info string) (string, error) {
	if info == "" {
		return "", nil
	}
	var member string
	for _, line := range strings.Split(strings.TrimSuffix(info, "\n"), "\n") {
		record := strings.SplitN(line, ":", 3)
		if len(record) != 3 || !strings.HasPrefix(record[2], "/") {
			return "", errRelayResourcePressure
		}
		id, err := strconv.ParseUint(record[0], 10, 64)
		if err != nil {
			return "", errRelayResourcePressure
		}
		if id == 0 {
			if member != "" || record[1] != "" || !relayCanonicalCgroupPath(record[2]) {
				return "", errRelayResourcePressure
			}
			member = record[2]
		}
	}
	return member, nil
}

func relayCanonicalCgroupPath(path string) bool {
	return len(path) < 4096 && filepath.IsAbs(path) && !strings.ContainsRune(path, 0) && filepath.Clean(path) == path
}

var relayCgroupMountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func relayFindCgroupMount(info, member string) (relayCgroupMount, error) {
	var best relayCgroupMount
	for _, line := range strings.Split(strings.TrimSuffix(info, "\n"), "\n") {
		left, right, found := strings.Cut(line, " - ")
		after := strings.Split(right, " ")
		if !found || len(after) < 3 {
			return relayCgroupMount{}, errRelayResourcePressure
		}
		if after[0] != "cgroup2" {
			continue
		}
		fields := strings.Split(left, " ")
		if len(fields) < 6 {
			return relayCgroupMount{}, errRelayResourcePressure
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 {
			return relayCgroupMount{}, errRelayResourcePressure
		}
		root := relayCgroupMountEscapes.Replace(fields[3])
		point := relayCgroupMountEscapes.Replace(fields[4])
		if !relayCanonicalCgroupPath(root) || !relayCanonicalCgroupPath(point) {
			continue // An inherited mount can lie outside this cgroup namespace.
		}
		contains := root == "/" || root == member || strings.HasPrefix(member, root+"/")
		if contains && (best.id == 0 || len(root) < len(best.root)) {
			best = relayCgroupMount{id: id, root: root, point: point}
		}
	}
	if best.id == 0 {
		return relayCgroupMount{}, errRelayResourcePressure
	}
	return best, nil
}

func relayOpenCgroupMount(mount relayCgroupMount) (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, mount.point, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, errRelayResourcePressure
	}
	var status unix.Statx_t
	var filesystem unix.Statfs_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &status) != nil ||
		status.Mask&unix.STATX_MNT_ID == 0 || status.Mnt_id != mount.id ||
		unix.Fstatfs(fd, &filesystem) != nil || filesystem.Type != unix.CGROUP2_SUPER_MAGIC {
		unix.Close(fd)
		return -1, errRelayResourcePressure
	}
	return fd, nil
}

func relayReadCgroupHierarchy(root int, relative string, pid int, counters *relayPressureCounters) error {
	if !filepath.IsLocal(relative) || filepath.Clean(relative) != relative || strings.Count(relative, "/") >= relayCgroupMaxDepth {
		return errRelayResourcePressure
	}
	for path := relative; ; path = filepath.Dir(path) {
		fd, err := unix.Openat2(root, path, &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: relayCgroupResolve,
		})
		if err != nil {
			return errRelayResourcePressure
		}
		readErr := relayReadCgroupDirectory(fd, path == relative, pid, counters)
		unix.Close(fd)
		if readErr != nil || path == "." {
			return readErr
		}
	}
}

func relayReadCgroupDirectory(fd int, member bool, pid int, counters *relayPressureCounters) error {
	if member && !relayCgroupContainsProcess(fd, pid) {
		return errRelayResourcePressure
	}
	cap, capErr := relayReadCgroupScalar(fd, "memory.max")
	current, currentErr := relayReadCgroupScalar(fd, "memory.current")
	if errors.Is(capErr, unix.ENOENT) && errors.Is(currentErr, unix.ENOENT) {
		return nil // No memory controller here, or the real hierarchy root.
	}
	if capErr != nil || currentErr != nil {
		return errRelayResourcePressure
	}
	used, err := strconv.ParseUint(current, 10, 64)
	if err != nil {
		return errRelayResourcePressure
	}
	if cap == "max" {
		return nil
	}
	limit, err := strconv.ParseUint(cap, 10, 64)
	if err != nil {
		return errRelayResourcePressure
	}
	free := limit - min(limit, used)
	limit = max(limit, 1) // A zero hard limit leaves no admission headroom.
	usedHigh, usedLow := bits.Mul64(limit-free, counters.memoryTotal)
	hostHigh, hostLow := bits.Mul64(counters.memoryTotal-counters.memoryFree, limit)
	if usedHigh > hostHigh || (usedHigh == hostHigh && usedLow > hostLow) {
		counters.memoryTotal = limit
		counters.memoryFree = free
	}
	return nil
}

func relayOpenCgroupFile(fd int, name string) (*os.File, error) {
	child, err := unix.Openat2(fd, name, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: relayCgroupResolve,
	})
	if err != nil {
		return nil, err
	}
	var status unix.Stat_t
	if unix.Fstat(child, &status) != nil || status.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(child)
		return nil, errRelayResourcePressure
	}
	return os.NewFile(uintptr(child), name), nil
}

func relayCgroupContainsProcess(fd, pid int) bool {
	file, err := relayOpenCgroupFile(fd, "cgroup.threads")
	if err != nil {
		return false
	}
	defer file.Close()
	// The process leader is a thread in its exact cgroup, even in a threaded
	// subtree where cgroup.procs cannot identify its individual membership.
	want := strconv.Itoa(pid) + "\n"
	reader := bufio.NewReaderSize(io.LimitReader(file, relayCgroupProcBound), relayCgroupScalarBound)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return false
		}
		if string(line) == want {
			return true
		}
	}
}

func relayReadCgroupScalar(fd int, name string) (string, error) {
	file, err := relayOpenCgroupFile(fd, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	value, err := relayReadCgroupBounded(file, relayCgroupScalarBound)
	return strings.TrimSuffix(value, "\n"), err
}
