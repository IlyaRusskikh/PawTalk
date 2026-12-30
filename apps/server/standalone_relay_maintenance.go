package main

import (
	"context"
	"errors"
	"log"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayMaintenanceInterval = 15 * time.Second
	relayMaintenanceBatch    = 32
	relayMaintenanceTimeout  = 4 * time.Second
	// Every protected activity write advances F and temporarily closes a
	// managed OPEN. Its durable open coverage marker makes a crash with a
	// buffered observation conservative, so this batch need not run per tick.
	relayManagedActivityFlushInterval = time.Hour
)

// Each configured store gets one bounded sweep per tick. Its cursor lives
// with the runtime and advances even when a single record cannot be removed.
func startStandaloneRelayMaintenance(ctx context.Context, mailbox relayDeviceMailbox, interval time.Duration,
	managedActivityInterval ...time.Duration) func() {
	var jobs []func(context.Context) error
	if mailbox.gate != nil && mailbox.gate.grantActivity != nil {
		if len(managedActivityInterval) == 1 && managedActivityInterval[0] > 0 {
			var pendingSince time.Time
			jobs = append(jobs, func(ctx context.Context) error {
				buffer := mailbox.gate.grantActivity
				buffer.mu.Lock()
				pending := len(buffer.order) != 0
				buffer.mu.Unlock()
				if !pending {
					pendingSince = time.Time{}
					return nil
				}
				now := time.Now()
				if pendingSince.IsZero() {
					pendingSince = now
					return nil
				}
				if now.Sub(pendingSince) < managedActivityInterval[0] {
					return nil
				}
				if err := mailbox.gate.flushGrantActivity(ctx); err != nil {
					return err
				}
				pendingSince = now
				return nil
			})
		} else {
			jobs = append(jobs, mailbox.gate.flushGrantActivity)
		}
	}
	if mailbox.gate != nil && mailbox.gate.grantInactivity != nil {
		jobs = append(jobs, mailbox.gate.retireInactiveGrants)
	}
	if mailbox.attachments != nil {
		var cursor relaypolicy.AttachmentCleanupCursor
		var through time.Time
		jobs = append(jobs, func(ctx context.Context) error {
			if cursor == (relaypolicy.AttachmentCleanupCursor{}) {
				through = mailbox.attachments.gate.clock()
			}
			next, _, err := mailbox.attachments.reconcile(ctx, cursor, relayMaintenanceBatch, through)
			cursor = next
			return err
		})
	}
	if _, ok := mailbox.broker.(relaypolicy.DeviceMailboxCleanupBroker); ok {
		var messages relaypolicy.DeviceMailboxCleanupSweep
		jobs = append(jobs, func(ctx context.Context) error {
			_, err := mailbox.reconcile(ctx, &messages, relayMaintenanceBatch)
			return err
		})
		if mailbox.friendRequests != nil && mailbox.signalPreKeys != nil {
			var requests relaypolicy.FriendRequestCleanupSweep
			jobs = append(jobs, func(ctx context.Context) error {
				_, err := mailbox.reconcileFriendRequests(ctx, &requests, relayMaintenanceBatch)
				return err
			})
		}
		if mailbox.friendResolutionEnabled() {
			var resolutions relaypolicy.FriendResolutionCleanupSweep
			jobs = append(jobs, func(ctx context.Context) error {
				_, err := mailbox.reconcileFriendResolutions(ctx, &resolutions, relayMaintenanceBatch)
				return err
			})
		}
		if mailbox.gate != nil && relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) && mailbox.qualifiedOpaqueFriendCapacity() {
			var opaque relaypolicy.OpaqueFriendCleanupSweep
			jobs = append(jobs, func(ctx context.Context) error {
				_, err := mailbox.reconcileOpaqueFriendEvents(ctx, &opaque, relayMaintenanceBatch)
				return err
			})
		}
	}
	if len(jobs) == 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			for _, job := range jobs {
				if ctx.Err() != nil {
					return
				}
				batchCtx, finish := context.WithTimeout(ctx, relayMaintenanceTimeout)
				err := job(batchCtx)
				finish()
				if err != nil && ctx.Err() == nil && !errors.Is(err, errRelayHostObservationDenied) &&
					!errors.Is(err, errRelaySessionDenied) {
					mailbox.gate.recordOperation(relayOperationMaintenanceFailure, 1)
					log.Print("DM Relay maintenance will retry an incomplete batch.")
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
