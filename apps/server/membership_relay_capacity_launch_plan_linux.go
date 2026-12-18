//go:build linux

package main

import (
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// readRelayCapacityLaunchPlan reads only the exact Host-owned, process-bound
// prelaunch choice. It is an input to closed bootstrap, never OPEN authority.
func readRelayCapacityLaunchPlan(mount, relayID, generation, runtime, session string) (*relayCapacityLaunchPlan, error) {
	if !filepath.IsAbs(mount) || filepath.Clean(mount) != mount ||
		!relayCapacityHex(relayID, false) || !relayCapacityHex(generation, false) ||
		!relayCapacityHex(runtime, false) || !relayCapacityHex(session, false) {
		return nil, errRelayCapacityNeutral
	}
	fd, err := unix.Open(mount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer unix.Close(fd)
	var directory unix.Stat_t
	if unix.Fstat(fd, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR ||
		directory.Uid != 0 || directory.Gid != 65532 || directory.Mode&0777 != 0750 {
		return nil, errRelayCapacityNeutral
	}
	planFD, err := unix.Openat(fd, "plan.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	file := os.NewFile(uintptr(planFD), "plan.json")
	defer file.Close()
	var info unix.Stat_t
	if unix.Fstat(planFD, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG ||
		info.Uid != 0 || info.Gid != 65532 || info.Mode&0777 != 0640 || info.Nlink != 1 ||
		info.Size < 1 || info.Size > relayCapacityNeutralFrameLimit {
		return nil, errRelayCapacityNeutral
	}
	raw, err := io.ReadAll(io.LimitReader(file, relayCapacityNeutralFrameLimit+1))
	if err != nil || len(raw) != int(info.Size) {
		return nil, errRelayCapacityNeutral
	}
	launch, err := decodeRelayCapacityLaunchPlan(raw, relayID, generation, runtime, session)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	return launch, nil
}
