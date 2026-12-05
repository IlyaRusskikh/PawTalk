package main

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRelayCgroupMembershipAndMount(t *testing.T) {
	for _, test := range []struct {
		name, membership, want string
		invalid                bool
	}{
		{name: "no cgroup"},
		{name: "v1 only", membership: "2:memory:/work\n1:name=systemd:/\n"},
		{name: "private root", membership: "0::/\n", want: "/"},
		{name: "hybrid leaf", membership: "2:cpu:/old\n0::/slice/worker:app\n", want: "/slice/worker:app"},
		{name: "outside namespace", membership: "0::/../other\n", invalid: true},
		{name: "truncated record", membership: "0::\n", invalid: true},
		{name: "duplicate", membership: "0::/\n0::/other\n", invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := relayParseCgroupMembership(test.membership)
			if got != test.want || test.invalid != errors.Is(err, errRelayResourcePressure) {
				t.Fatalf("membership %q, %v, want %q (invalid %t)", got, err, test.want, test.invalid)
			}
		})
	}

	info := `98 60 8:1 / / rw - ext4 /dev/root rw
99 60 0:27 /slice/work /narrow rw - cgroup2 cgroup rw
100 60 0:27 /slice/work-o /unrelated rw - cgroup2 cgroup rw
101 60 0:27 /slice /left\040side ro - cgroup2 cgroup rw
102 60 0:27 /.. /older-cgroup rw - cgroup2 cgroup rw
`
	want := relayCgroupMount{id: 101, root: "/slice", point: "/left side"}
	if got, err := relayFindCgroupMount(info, "/slice/work/worker"); got != want || err != nil {
		t.Fatalf("widest visible mount %+v, %v, want %+v", got, err, want)
	}
	if _, err := relayFindCgroupMount(info, "/slices/worker"); !errors.Is(err, errRelayResourcePressure) {
		t.Fatalf("name prefix matched unrelated mount: %v", err)
	}
	if _, err := relayReadCgroupBounded(strings.NewReader(strings.Repeat("1", relayCgroupProcBound+1)), relayCgroupProcBound); !errors.Is(err, errRelayResourcePressure) {
		t.Fatalf("oversized metadata accepted: %v", err)
	}
}

func TestRelayCgroupMemoryPreservesStrongestPressure(t *testing.T) {
	for _, test := range []struct {
		name                 string
		parentMax, parentUse string
		leafMax, leafUse     string
		hostTotal, hostFree  uint64
		wantTotal, wantFree  uint64
		invalid              bool
	}{
		{name: "unlimited leaf with busy parent", parentMax: "200", parentUse: "190", leafMax: "max", leafUse: "20", hostTotal: 100, hostFree: 80, wantTotal: 200, wantFree: 10},
		{name: "tight leaf", parentMax: "200", parentUse: "190", leafMax: "50", leafUse: "49", hostTotal: 100, hostFree: 80, wantTotal: 50, wantFree: 1},
		{name: "host remains active signal", parentMax: "200", parentUse: "190", leafMax: "max", leafUse: "49", hostTotal: 100, hostFree: 2, wantTotal: 100, wantFree: 2},
		{name: "controller not enabled", hostTotal: 100, hostFree: 80, wantTotal: 100, wantFree: 80},
		{name: "over limit", leafMax: "15", leafUse: "20", hostTotal: 100, hostFree: 80, wantTotal: 15, wantFree: 0},
		{name: "zero limit", leafMax: "0", leafUse: "0", hostTotal: 100, hostFree: 80, wantTotal: 1, wantFree: 0},
		{name: "large ratios", leafMax: "18446744073709551615", leafUse: "18446744073709551613", hostTotal: math.MaxUint64, hostFree: 3, wantTotal: math.MaxUint64, wantFree: 2},
		{name: "missing current", leafMax: "max", hostTotal: 100, hostFree: 80, invalid: true},
		{name: "missing maximum", leafUse: "20", hostTotal: 100, hostFree: 80, invalid: true},
		{name: "malformed current under max", leafMax: "max", leafUse: "20 40", hostTotal: 100, hostFree: 80, invalid: true},
		{name: "oversized maximum", leafMax: strings.Repeat("9", relayCgroupScalarBound+1), leafUse: "20", hostTotal: 100, hostFree: 80, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			relayCgroupTestFile(t, root, "parent/leaf/cgroup.threads", "42")
			relayCgroupTestFile(t, root, "parent/memory.max", test.parentMax)
			relayCgroupTestFile(t, root, "parent/memory.current", test.parentUse)
			relayCgroupTestFile(t, root, "parent/leaf/memory.max", test.leafMax)
			relayCgroupTestFile(t, root, "parent/leaf/memory.current", test.leafUse)
			fd := relayCgroupTestRoot(t, root)
			counters := relayPressureCounters{memoryTotal: test.hostTotal, memoryFree: test.hostFree}
			err := relayReadCgroupHierarchy(fd, "parent/leaf", 42, &counters)
			if test.invalid {
				if !errors.Is(err, errRelayResourcePressure) {
					t.Fatalf("invalid pressure reading accepted: %v", err)
				}
				return
			}
			if counters.memoryTotal != test.wantTotal || counters.memoryFree != test.wantFree || err != nil {
				t.Fatalf("total/free %d/%d, %v, want %d/%d", counters.memoryTotal, counters.memoryFree, err, test.wantTotal, test.wantFree)
			}
		})
	}
}

func TestRelayCgroupMemoryRequiresPinnedMembership(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	relayCgroupTestFile(t, outside, "cgroup.threads", "42")
	relayCgroupTestFile(t, outside, "memory.current", "50")
	relayCgroupTestFile(t, root, "member/cgroup.threads", "42")
	relayCgroupTestFile(t, root, "member/memory.max", "100")
	if err := os.Symlink(outside, filepath.Join(root, "foreign")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "memory.current"), filepath.Join(root, "member/memory.current")); err != nil {
		t.Fatal(err)
	}
	fd := relayCgroupTestRoot(t, root)
	for _, path := range []string{"foreign", "member", "../outside", strings.Repeat("a/", relayCgroupMaxDepth) + "member"} {
		counters := relayPressureCounters{memoryTotal: 100, memoryFree: 80}
		if err := relayReadCgroupHierarchy(fd, path, 42, &counters); !errors.Is(err, errRelayResourcePressure) {
			t.Fatalf("foreign or unbounded path %q accepted: %v", path, err)
		}
	}
	relayCgroupTestFile(t, root, "different/cgroup.threads", "12342")
	if err := relayReadCgroupHierarchy(fd, "different", 42, &relayPressureCounters{memoryTotal: 100}); !errors.Is(err, errRelayResourcePressure) {
		t.Fatalf("wrong PID accepted: %v", err)
	}
	if fd, err := relayOpenCgroupMount(relayCgroupMount{id: 99, point: root}); !errors.Is(err, errRelayResourcePressure) {
		unix.Close(fd)
		t.Fatalf("non-cgroup filesystem accepted: %v", err)
	}
}

func relayCgroupTestFile(t *testing.T, root, path, value string) {
	t.Helper()
	if value == "" {
		return
	}
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func relayCgroupTestRoot(t *testing.T, root string) int {
	t.Helper()
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}
