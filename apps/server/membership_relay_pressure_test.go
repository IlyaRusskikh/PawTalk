//go:build linux || windows

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func testRelayPressurePolicy() relayPressurePolicy {
	return relayPressurePolicy{cpuHigh: 90, cpuLow: 75, memoryHigh: 90, memoryLow: 75,
		diskLow: 100, diskHigh: 200, interval: time.Second}
}

func TestRelayResourcePressureWatermarksAndStaleSamples(t *testing.T) {
	policy := testRelayPressurePolicy()
	state := &relayPressureState{maxSampleAge: 3 * time.Second}
	now := time.Now()
	low := relayPressureSample{cpuUsedPercent: 25, memoryUsedPercent: 30, diskFreeBytes: 300, diskMeasured: true}
	mid := relayPressureSample{cpuUsedPercent: 85, memoryUsedPercent: 80, diskFreeBytes: 150, diskMeasured: true}
	step := func(sample relayPressureSample, err error, want bool) {
		t.Helper()
		now = now.Add(time.Second)
		state.observe(now, policy, sample, err)
		if got := state.constrained(now); got != want {
			t.Fatalf("resource sample %+v, error %v: constrained=%t, want %t", sample, err, got, want)
		}
	}
	if !state.constrained(now) || (*relayPressureState)(nil).constrained(now) {
		t.Fatal("unknown configured pressure should constrain ingress, absent policy should preserve existing behavior")
	}
	openAfterLow := func() {
		t.Helper()
		step(low, nil, true)
		step(low, nil, true)
		step(low, nil, false)
	}
	openAfterLow()
	step(mid, nil, false)
	for _, sample := range []relayPressureSample{
		{cpuUsedPercent: 90, memoryUsedPercent: 30, diskFreeBytes: 300, diskMeasured: true},
		{cpuUsedPercent: 25, memoryUsedPercent: 90, diskFreeBytes: 300, diskMeasured: true},
		{cpuUsedPercent: 25, memoryUsedPercent: 30, diskFreeBytes: 100, diskMeasured: true},
		{cpuUsedPercent: 25, memoryUsedPercent: 30, diskFreeBytes: 300},
	} {
		step(sample, nil, true)
		step(low, nil, true)
		step(mid, nil, true)
		openAfterLow()
	}
	step(low, errors.New("sample unavailable"), true)
	openAfterLow()
	now = now.Add(4 * time.Second)
	if !state.constrained(now) {
		t.Fatal("stale pressure sample left new work enabled")
	}
	openAfterLow()
	step(low, errors.New("sample unavailable"), true)
	step(low, nil, true)
	step(low, nil, true)
	now = now.Add(4 * time.Second)
	openAfterLow()
}

func TestRelayLocalPressureSampling(t *testing.T) {
	directory := t.TempDir()
	stats, err := readRelayPressureCounters([]string{directory})
	if err != nil || !stats.diskMeasured || stats.cpuTotal == 0 || stats.cpuIdle > stats.cpuTotal ||
		stats.memoryTotal == 0 || stats.memoryFree > stats.memoryTotal || stats.diskFree == 0 {
		t.Fatalf("invalid OS counters: %+v, %v", stats, err)
	}
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), relaypolicy.FriendCodeScope{
		RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64),
	})
	attachmentFree, err := lease.(relayAttachmentPressureSource).attachmentPressureProbe()
	if err != nil {
		t.Fatal(err)
	}
	sample, err := newRelayLocalPressureSampler([]string{directory}, attachmentFree)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := sample(); !errors.Is(err, errRelayResourcePressure) || !observed.diskMeasured || observed.diskFreeBytes == 0 {
		t.Fatalf("first observation should have a disk sample even without a CPU delta: %+v, %v", observed, err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		observed, err := sample()
		if err == nil && observed.diskMeasured && observed.diskFreeBytes > 0 && observed.cpuUsedPercent <= 100 && observed.memoryUsedPercent <= 100 {
			return
		}
	}
	t.Fatal("OS sampler did not report a fresh observation")
}
