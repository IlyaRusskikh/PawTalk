package main

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"
)

var errRelayResourcePressure = errors.New("Relay ingress temporarily constrained")

type relayPressureSample struct {
	cpuUsedPercent    uint8
	memoryUsedPercent uint8
	diskFreeBytes     uint64
	diskMeasured      bool
}

// Only the qualified launch owner supplies this policy and its local source.
// The low watermarks must all hold before new work is readmitted.
type relayPressurePolicy struct {
	cpuHigh, cpuLow       uint8
	memoryHigh, memoryLow uint8
	diskLow, diskHigh     uint64
	interval              time.Duration
	sample                func() (relayPressureSample, error)
}

func (policy relayPressurePolicy) valid() bool {
	return policy.interval >= time.Second && policy.interval <= 30*time.Second &&
		policy.cpuHigh <= 100 && policy.cpuLow < policy.cpuHigh &&
		policy.memoryHigh <= 100 && policy.memoryLow < policy.memoryHigh &&
		policy.diskLow > 0 && policy.diskLow < policy.diskHigh
}

type relayPressureState struct {
	lastAllowed  atomic.Pointer[time.Time]
	disk         atomic.Pointer[relayRuntimeDiskObservation]
	lastObserved time.Time // accessed only by the sampler
	lowSamples   int       // accessed only by the sampler
	maxSampleAge time.Duration
}

func (state *relayPressureState) diskObservation(now time.Time) *relayRuntimeDiskObservation {
	if state != nil {
		sample := state.disk.Load()
		if sample != nil && sample.ObservedAtMS <= now.UnixMilli() && now.UnixMilli() < sample.ExpiresAtMS {
			return sample
		}
	}
	return nil
}

func (state *relayPressureState) constrained(now time.Time) bool {
	if state == nil {
		return false
	}
	last := state.lastAllowed.Load()
	return last == nil || now.Before(*last) || now.Sub(*last) > state.maxSampleAge
}

func (state *relayPressureState) observe(now time.Time, policy relayPressurePolicy, sample relayPressureSample, err error) {
	if !state.lastObserved.IsZero() && (now.Before(state.lastObserved) || now.Sub(state.lastObserved) > state.maxSampleAge) {
		state.lastAllowed.Store(nil)
		state.lowSamples = 0
	}
	state.lastObserved = now
	var disk *relayRuntimeDiskObservation
	expires := now.Add(state.maxSampleAge).UnixMilli()
	if sample.diskMeasured &&
		sample.diskFreeBytes <= relayHostSafeInteger && policy.diskLow < policy.diskHigh &&
		policy.diskLow > 0 && policy.diskHigh <= relayHostSafeInteger && now.UnixMilli() > 0 && expires <= relayHostSafeInteger {
		disk = &relayRuntimeDiskObservation{ObservedAtMS: now.UnixMilli(), ExpiresAtMS: expires,
			FreeBytes: int64(sample.diskFreeBytes), Minimum: int64(policy.diskLow), Recovery: int64(policy.diskHigh)}
	}
	state.disk.Store(disk)
	if err != nil || !sample.diskMeasured || sample.cpuUsedPercent > 100 || sample.memoryUsedPercent > 100 ||
		sample.cpuUsedPercent >= policy.cpuHigh || sample.memoryUsedPercent >= policy.memoryHigh ||
		sample.diskFreeBytes <= policy.diskLow {
		state.lastAllowed.Store(nil)
		state.lowSamples = 0
		return
	}
	if state.constrained(now) {
		if sample.cpuUsedPercent > policy.cpuLow || sample.memoryUsedPercent > policy.memoryLow ||
			sample.diskFreeBytes < policy.diskHigh {
			state.lowSamples = 0
			return
		}
		state.lowSamples++
		if state.lowSamples < 3 {
			return
		}
	}
	state.lowSamples = 0
	state.lastAllowed.Store(&now)
}

type relayPressureCounters struct {
	cpuTotal, cpuIdle       uint64
	memoryTotal, memoryFree uint64
	diskFree                uint64
	diskMeasured            bool
}

type relayAttachmentPressureSource interface {
	attachmentPressureProbe() (func() (uint64, error), error)
}

func newRelayLocalPressureSampler(paths []string, attachmentFree func() (uint64, error)) (func() (relayPressureSample, error), error) {
	if len(paths) == 0 || len(paths) > 4 {
		return nil, errRelayHostObservationDenied
	}
	paths = slices.Clone(paths)
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			return nil, errRelayHostObservationDenied
		}
	}
	var prior relayPressureCounters
	return func() (relayPressureSample, error) {
		current, err := readRelayPressureCounters(paths)
		if current.diskMeasured && attachmentFree != nil {
			free, diskErr := attachmentFree()
			if diskErr != nil {
				prior = relayPressureCounters{}
				return relayPressureSample{}, diskErr
			}
			current.diskFree = min(current.diskFree, free)
		}
		sample := relayPressureSample{diskFreeBytes: current.diskFree, diskMeasured: current.diskMeasured}
		if err != nil {
			prior = relayPressureCounters{}
			return sample, err
		}
		previous := prior
		prior = current
		if previous.cpuTotal == 0 || current.cpuTotal <= previous.cpuTotal || current.cpuIdle < previous.cpuIdle ||
			current.memoryTotal == 0 || current.memoryFree > current.memoryTotal {
			return sample, errRelayResourcePressure
		}
		total, idle := current.cpuTotal-previous.cpuTotal, current.cpuIdle-previous.cpuIdle
		if idle > total {
			return sample, errRelayResourcePressure
		}
		percent := func(used, available uint64) uint8 {
			return uint8(math.Ceil(100 * (float64(used) / float64(available))))
		}
		sample.cpuUsedPercent = percent(total-idle, total)
		sample.memoryUsedPercent = percent(current.memoryTotal-current.memoryFree, current.memoryTotal)
		return sample, nil
	}, nil
}

func startRelayPressureMonitor(ctx context.Context, policy *relayPressurePolicy, record func(relayOperationEvent, int64)) (*relayPressureState, func()) {
	if policy == nil {
		return nil, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	state := &relayPressureState{maxSampleAge: 3 * policy.interval}
	go func() {
		ticker := time.NewTicker(policy.interval)
		defer ticker.Stop()
		constrained := true
		for ctx.Err() == nil {
			started := time.Now()
			sample, err := policy.sample()
			if ctx.Err() != nil {
				return
			}
			if time.Since(started) > policy.interval {
				sample.diskMeasured = false
				err = errRelayResourcePressure
			}
			state.observe(started, *policy, sample, err)
			current := state.constrained(started)
			if current != constrained && record != nil {
				if current {
					record(relayOperationIngressConstrained, 1)
				} else {
					record(relayOperationIngressRecovered, 1)
				}
			}
			constrained = current
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	// A stalled OS sample has no write access and cannot block Relay shutdown.
	return state, cancel
}
