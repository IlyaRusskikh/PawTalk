package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayRequestRateUsesTransportAddressAndIndependentClasses(t *testing.T) {
	now := time.Now()
	rate := newRelayRequestRate(relayRequestRateLimits{authTotal: 3, authIP: 2, contactTotal: 4, contactIP: 3,
		newProfile: 3, newDevice: 2}, func() time.Time { return now })
	ctx := t.Context()
	check := func(operation, address string, want error) {
		t.Helper()
		if _, err := rate.admitIngress(ctx, operation, address); !errors.Is(err, want) {
			t.Fatalf("%s from %s: %v, want %v", operation, address, err, want)
		}
	}
	check("begin", "192.0.2.1:101", nil)
	check("finish", "[::ffff:192.0.2.1]:103", nil)
	check("begin", "192.0.2.1:105", errRelayRequestRate)
	check("begin", "[2001:db8:20:30::1]:99", nil)
	check("finish", "192.0.2.2:11", errRelayRequestRate)
	check("submitFriend", "192.0.2.1:105", nil)
	check("claimPreKey", "[2001:db8:20:30::1]:102", nil)
	check("submitDeviceFriend", "[2001:db8:20:30::2]:104", nil)
	check("claimConsentPreKey", "[2001:db8:20:30:1::1]:106", nil)
	check("claimOwnDeviceSyncPreKey", "[2001:db8:20:30:2::1]:108", errRelayRequestRate)
	check("issueOpaqueFriendCapability", "192.0.2.1:109", errRelayRequestRate)
	check("acknowledgeFriend", "192.0.2.1:105", nil)
	check("fetchFriend", "192.0.2.1:105", nil)
	check("begin", "192.0.2.2:11", errRelayRequestRate)
	now = now.Add(time.Minute)
	check("begin", "192.0.2.1:101", nil)
	if len(rate.authByIP) != 1 || len(rate.contactByIP) != 0 {
		t.Fatal("address windows retained expired buckets")
	}
}

func TestRelayRequestRateChargesVerifiedWorkOnceAcrossHostReplay(t *testing.T) {
	rate := newRelayRequestRate(relayRequestRateLimits{authTotal: 8, authIP: 8, contactTotal: 12, contactIP: 12,
		newProfile: 2, newDevice: 1}, time.Now)
	ctx := t.Context()
	ticket := func() context.Context {
		t.Helper()
		candidate, err := rate.admitIngress(ctx, "claimPreKey", "192.0.2.1:101")
		if err != nil {
			t.Fatal(err)
		}
		return candidate
	}
	charge := func(ticket context.Context, profile, device string, want error) {
		t.Helper()
		if err := chargeRelayNewContact(ticket, profile, device); !errors.Is(err, want) {
			t.Fatalf("charge %s/%s: %v, want %v", profile, device, err, want)
		}
	}
	original := ticket()
	charge(original, "profile-a", "one", nil)
	charge(original, "profile-a", "one", nil)
	charge(original, "profile-a", "two", errRelayRequestRate)
	charge(ticket(), "profile-a", "one", errRelayRequestRate)
	charge(ticket(), "profile-a", "two", nil)
	charge(ticket(), "profile-a", "three", errRelayRequestRate)
	charge(ticket(), "profile-b", "one", nil)
}

func TestRelayRequestRateBoundsConcurrentNewWork(t *testing.T) {
	rate := newRelayRequestRate(relayRequestRateLimits{contactTotal: 8, newProfile: 15, newDevice: 15}, time.Now)
	actor := relayRequestDevice{profile: "same-profile", device: "same-device"}
	var admitted atomic.Int32
	var callers sync.WaitGroup
	for range 24 {
		callers.Go(func() {
			if rate.allowNewContact(actor) {
				admitted.Add(1)
			}
		})
	}
	callers.Wait()
	if admitted.Load() != 8 {
		t.Fatalf("concurrent new work accepted = %d, want 8", admitted.Load())
	}
}
