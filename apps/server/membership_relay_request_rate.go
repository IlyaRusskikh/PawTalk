package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

var errRelayRequestRate = errors.New("Relay request rate exceeded")

type relayRequestRateLimits struct {
	authTotal, authIP       int
	contactTotal, contactIP int
	newProfile, newDevice   int
}

func standardRelayRequestRateLimits() relayRequestRateLimits {
	// Shared addresses have broader budgets than individually authorized
	// devices. The two operation classes keep separate address and room caps.
	return relayRequestRateLimits{authTotal: 24_000, authIP: 2_400, contactTotal: 4_096, contactIP: 512,
		newProfile: 80, newDevice: 20}
}

type relayRequestRate struct {
	mu           sync.Mutex
	limits       relayRequestRateLimits
	clock        func() time.Time
	windowStart  time.Time
	authCount    int
	contactCount int
	newCount     int
	authByIP     map[netip.Prefix]int
	contactByIP  map[netip.Prefix]int
	newByProfile map[string]int
	newByDevice  map[relayRequestDevice]int
}

type relayRequestDevice struct {
	profile string
	device  string
}

func newRelayRequestRate(limits relayRequestRateLimits, clock func() time.Time) *relayRequestRate {
	return &relayRequestRate{limits: limits, clock: clock, authByIP: make(map[netip.Prefix]int),
		contactByIP: make(map[netip.Prefix]int), newByProfile: make(map[string]int),
		newByDevice: make(map[relayRequestDevice]int)}
}

func relayRequestAddress(remote string) netip.Prefix {
	address, err := netip.ParseAddrPort(remote)
	if err != nil {
		// Unknown transport addresses share a bucket and gain no exemption.
		return netip.Prefix{}
	}
	ip := address.Addr().Unmap().WithZone("")
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func (rate *relayRequestRate) rollWindow() {
	now := rate.clock()
	if rate.windowStart.IsZero() || now.Sub(rate.windowStart) >= time.Minute {
		rate.windowStart = now
		rate.authCount, rate.contactCount, rate.newCount = 0, 0, 0
		clear(rate.authByIP)
		clear(rate.contactByIP)
		clear(rate.newByProfile)
		clear(rate.newByDevice)
	}
}

func (rate *relayRequestRate) admitIngress(ctx context.Context, operation, remote string) (context.Context, error) {
	if rate == nil {
		return ctx, nil
	}
	switch operation {
	case "begin", "finish":
		return ctx, rate.admitAuthentication(remote)
	case "claimPreKey", "submitFriend", "submitDeviceFriend", "claimConsentPreKey", "claimOwnDeviceSyncPreKey",
		"joinRouteCandidateConsent", "issueOpaqueFriendCapability", "issueOpaqueFriendControlCapability", "submitOpaqueFriendEvent",
		"observeFriendEventFenceOutcomeV7":
	default:
		return ctx, nil
	}
	address := relayRequestAddress(remote)
	rate.mu.Lock()
	defer rate.mu.Unlock()
	rate.rollWindow()
	// A new entry is created only after the global count admits the attempt,
	// so distinct addresses cannot grow the maps beyond the room ceilings.
	if rate.contactCount >= rate.limits.contactTotal || rate.contactByIP[address] >= rate.limits.contactIP {
		return ctx, errRelayRequestRate
	}
	rate.contactCount++
	rate.contactByIP[address]++
	return context.WithValue(ctx, relayContactRateKey{}, &relayContactRateTicket{rate: rate}), nil
}

func (rate *relayRequestRate) admitAuthentication(remote string) error {
	address := relayRequestAddress(remote)
	rate.mu.Lock()
	defer rate.mu.Unlock()
	rate.rollWindow()
	if rate.authCount >= rate.limits.authTotal || rate.authByIP[address] >= rate.limits.authIP {
		return errRelayRequestRate
	}
	rate.authCount++
	rate.authByIP[address]++
	return nil
}

func (rate *relayRequestRate) allowNewContact(actor relayRequestDevice) bool {
	rate.mu.Lock()
	defer rate.mu.Unlock()
	rate.rollWindow()
	if rate.newCount >= rate.limits.contactTotal || rate.newByProfile[actor.profile] >= rate.limits.newProfile ||
		rate.newByDevice[actor] >= rate.limits.newDevice {
		return false
	}
	rate.newByProfile[actor.profile]++
	rate.newByDevice[actor]++
	rate.newCount++
	return true
}

type relayContactRateKey struct{}

// Each HTTP request can spend the profile/device budget once. The durable
// caller invokes this after identifying new work, so both authority writes use
// one decision and exact replays use only the room/address attempt budget.
type relayContactRateTicket struct {
	rate    *relayRequestRate
	once    sync.Once
	actor   relayRequestDevice
	allowed bool
}

func chargeRelayNewContact(ctx context.Context, profile, device string) error {
	ticket, _ := ctx.Value(relayContactRateKey{}).(*relayContactRateTicket)
	if ticket == nil {
		return nil
	}
	actor := relayRequestDevice{profile: profile, device: device}
	ticket.once.Do(func() {
		ticket.actor = actor
		ticket.allowed = ticket.rate.allowNewContact(actor)
	})
	if !ticket.allowed || ticket.actor != actor {
		return errRelayRequestRate
	}
	return nil
}
