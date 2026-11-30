package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	relayComposeCheckpointStage   = "/run/pawtalk/relay-checkpoint-stage"
	relayComposeCheckpointBinding = "PAWTALK_RELAY_CHECKPOINT_STATE_BINDING"
)

type relayComposeCheckpointOffer struct {
	device, inode uint64
	changed       syscall.Timespec
}

// A qualified Compose owner checks staging and the broker before watching
// for a new private checkpoint socket. Nothing starts for the stock owner.
func startStandaloneRelayCheckpoint(ctx context.Context, mailbox relayDeviceMailbox, configured *relayCheckpointWirePolicy) (func(), error) {
	if configured == nil {
		return func() {}, nil
	}
	policy := *configured
	installed := os.Getenv(relayComposeCheckpointBinding)
	if !validHexID(installed, 64) || (policy.stateBinding != "" && policy.stateBinding != installed) {
		return nil, errRelayCheckpointWireDenied
	}
	policy.stateBinding = installed
	_, staged := mailbox.broker.(relayBrokerCheckpointProvider)
	_, retained := mailbox.broker.(relayFinalBrokerCheckpointProvider)
	_, bounded := relayCheckpointReplyLimit(policy.maxAttachments)
	if !staged || !retained || !bounded || mailbox.gate == nil || mailbox.gate.secret == [32]byte{} ||
		mailbox.attachments == nil || mailbox.attachments.limits.MaxReservations > policy.maxAttachments ||
		!policy.retainUntilRelease || policy.requirePaused == nil ||
		policy.maxBrokerBytes <= 0 || policy.maxBrokerBytes > relayHostSafeInteger || ctx.Err() != nil {
		return nil, errRelayCheckpointWireDenied
	}
	dir, err := openRelayComposeHostDirectory(relayComposeAuthorityDirectory)
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	secret, err := readRelayComposeHostKey(dir)
	defer clear(secret[:])
	if err != nil || !hmac.Equal(secret[:], mailbox.gate.secret[:]) {
		_ = syscall.Close(dir)
		return nil, errRelayCheckpointWireDenied
	}
	staging, err := openRelayComposeCheckpointStage()
	if err != nil {
		_ = syscall.Close(dir)
		return nil, err
	}
	endpoint := filepath.Join("/proc/self/fd", strconv.Itoa(dir), relayCheckpointSocket)
	transport := relayHostUnixTransport{path: endpoint, composeHost: true}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer syscall.Close(dir)
		defer staging.Close()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		watchRelayComposeCheckpointOffers(ctx, ticker.C, func() (relayComposeCheckpointOffer, bool) {
			return inspectRelayComposeCheckpointOffer(endpoint)
		}, func(offer relayComposeCheckpointOffer) {
			if err := serveRelayComposeCheckpointOffer(ctx, transport, offer, mailbox, staging, policy); err != nil && ctx.Err() == nil {
				log.Print("DM Relay checkpoint exchange ended without confirmation.")
			}
		})
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

func inspectRelayComposeCheckpointOffer(endpoint string) (relayComposeCheckpointOffer, bool) {
	var info syscall.Stat_t
	if syscall.Lstat(endpoint, &info) != nil || !relayComposeNodeMatches(info, syscall.S_IFSOCK|0660) {
		return relayComposeCheckpointOffer{}, false
	}
	return relayComposeCheckpointOffer{device: info.Dev, inode: info.Ino, changed: info.Ctim}, true
}

func watchRelayComposeCheckpointOffers(ctx context.Context, ticks <-chan time.Time,
	inspect func() (relayComposeCheckpointOffer, bool), serve func(relayComposeCheckpointOffer)) {
	attempted := make(map[relayComposeCheckpointOffer]struct{})
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case _, open := <-ticks:
			if !open || ctx.Err() != nil {
				return
			}
			if offer, valid := inspect(); valid {
				if _, seen := attempted[offer]; seen {
					continue
				}
				// A failed or ambiguous exchange cannot retry the same offer.
				attempted[offer] = struct{}{}
				serve(offer)
			}
		}
	}
}

func serveRelayComposeCheckpointOffer(ctx context.Context, transport relayHostUnixTransport, offer relayComposeCheckpointOffer,
	mailbox relayDeviceMailbox, staging *os.Root, policy relayCheckpointWirePolicy) error {
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(ctx)
	if err != nil {
		return errRelayCheckpointWireDenied
	}
	defer connection.Close()
	if current, valid := inspectRelayComposeCheckpointOffer(transport.path); !valid || current != offer {
		return errRelayCheckpointWireDenied
	}
	if err := checkRelaySQLiteCheckpointDirectory(staging); err != nil {
		return err
	}
	return serveRelayCheckpointCapture(ctx, connection, mailbox, staging, policy)
}

func openRelayComposeCheckpointStage() (*os.Root, error) {
	if os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		return nil, errRelayCheckpointWireDenied
	}
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	defer mounts.Close()
	if !relayComposeHasCheckpointStage(mounts) {
		return nil, errRelayCheckpointWireDenied
	}
	root, err := os.OpenRoot(relayComposeCheckpointStage)
	if err != nil {
		return nil, errRelayCheckpointWireDenied
	}
	if checkRelaySQLiteCheckpointDirectory(root) == nil {
		info, err := root.Stat(".")
		if err == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if ok && stat.Uid == relayComposeServerID && stat.Gid == relayComposeServerID && stat.Mode == syscall.S_IFDIR|0700 {
				return root, nil
			}
		}
	}
	_ = root.Close()
	return nil, errRelayCheckpointWireDenied
}

func relayComposeHasCheckpointStage(mounts io.Reader) bool {
	found := false
	scanner := bufio.NewScanner(mounts)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || fields[4] != relayComposeCheckpointStage {
			continue
		}
		options := strings.Split(fields[5], ",")
		if found || !slices.Contains(options, "rw") || slices.Contains(options, "ro") {
			return false
		}
		found = true
	}
	return found && scanner.Err() == nil
}

func serveRelayUnixCheckpoint(ctx context.Context, transport relayHostUnixTransport, mailbox relayDeviceMailbox,
	staging *os.Root, policy relayCheckpointWirePolicy) error {
	ctx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(ctx)
	if err != nil {
		return errRelayCheckpointWireDenied
	}
	defer connection.Close()
	return serveRelayCheckpointCapture(ctx, connection, mailbox, staging, policy)
}
