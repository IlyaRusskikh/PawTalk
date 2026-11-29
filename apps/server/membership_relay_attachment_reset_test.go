package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayResetReconcilesAttachmentLedgerScope(t *testing.T) {
	for _, scenario := range []string{"current", "pre-attachments", "pre-references", "pre-progress", "foreign", "foreign-reference", "foreign-progress"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
			community := bootstrapTestServer(t, fixture.store, newTestMemberSigner(1))
			genesis := testRelayAuthorityGenesis(t, fixture.relaySessionTestFixture, fixture.previous)
			if scenario == "pre-attachments" || scenario == "pre-references" || scenario == "pre-progress" {
				if _, err := fixture.store.db.ExecContext(ctx, "DROP TABLE main."+relaypolicy.AttachmentUploadTable); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "pre-attachments":
				if _, err := fixture.store.db.ExecContext(ctx, "DROP TABLE main."+relaypolicy.DeviceAttachmentTable); err != nil {
					t.Fatal(err)
				}
				if _, err := fixture.store.db.ExecContext(ctx, "DROP TABLE main."+relaypolicy.AttachmentTable); err != nil {
					t.Fatal(err)
				}
			case "pre-references":
				if _, err := fixture.store.db.ExecContext(ctx, "DROP TABLE main."+relaypolicy.DeviceAttachmentTable); err != nil {
					t.Fatal(err)
				}
			default:
				mutation := func(ctx context.Context, tx *sql.Tx) error {
					policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
					sender, recipient := strings.Repeat("1", 64), strings.Repeat("2", 64)
					for _, grant := range []relaypolicy.GrantRequest{
						{ID: "attachment-sender", ProfileID: sender, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour)},
						{ID: "attachment-recipient", ProfileID: recipient, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour)},
					} {
						if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, policy, grant); err != nil {
							return err
						}
					}
					address := relaypolicy.DeviceEnvelopeAddress{
						DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: sender, SenderDeviceID: strings.Repeat("3", 64), EnvelopeID: strings.Repeat("4", 64)},
						RecipientID:       recipient, RecipientDeviceID: strings.Repeat("5", 64),
					}
					object, err := relaypolicy.ReserveAttachment(ctx, tx, fixture.previous.scope, fixture.now, relaypolicy.AttachmentLimits{
						MaxAttachmentBytes: 64, MaxReservedBytes: 64, MaxReservations: 1, MaxRetainedReservations: 2,
						MaxSenderReservedBytes: 64, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Hour,
					}, [32]byte{1}, relaypolicy.AttachmentRequest{
						RequestID: [32]byte{1}, Address: address,
						SenderGrantID: "attachment-sender", RecipientGrantID: "attachment-recipient",
						RouteRevision: 1, ExpiresAt: fixture.now.Add(time.Minute), CiphertextBytes: 8,
					})
					if err != nil {
						return err
					}
					if scenario == "foreign-progress" {
						return relaypolicy.AdvanceAttachmentUpload(ctx, tx, fixture.now, object, 0, 2)
					}
					if scenario == "current" {
						if err := relaypolicy.AdvanceAttachmentUpload(ctx, tx, fixture.now, object, 0, object.Request.CiphertextBytes); err != nil {
							return err
						}
					}
					if _, err := relaypolicy.PublishAttachment(ctx, tx, fixture.now, object); err != nil {
						return err
					}
					envelope, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, fixture.previous.scope, fixture.now,
						relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1},
						relaypolicy.DeviceEnvelope{
							DeviceEnvelopeAddress: address, SenderGrantID: object.Request.SenderGrantID, RecipientGrantID: object.Request.RecipientGrantID,
							ExpiresAt: fixture.now.Add(30 * time.Second), Ciphertext: []byte("fixture opaque envelope"),
						})
					if err != nil {
						return err
					}
					return relaypolicy.BindDeviceAttachments(ctx, tx, fixture.previous.scope, fixture.now, envelope, 1, true, [][32]byte{object.ID})
				}
				head, err := fixture.previous.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
				if err != nil {
					t.Fatal(err)
				}
				if err := fixture.previous.commitPrepared(ctx, genesis, head, mutation); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "foreign" {
				if _, err := fixture.store.db.ExecContext(ctx, "UPDATE main.relay_attachments SET generation_id = ?", fixture.successor.scope.GenerationID); err != nil {
					t.Fatal(err)
				}
				if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); !errors.Is(err, errRelayServerAuthorityMismatch) {
					t.Fatalf("reset accepted foreign attachment metadata: %v", err)
				}
				return
			}
			if scenario == "foreign-reference" || scenario == "foreign-progress" {
				tx := fixture.tx(t)
				defer tx.Rollback()
				// A restore must reject foreign child records independently
				// of each table's reference to an object in the same generation.
				table := relaypolicy.DeviceAttachmentTable
				if scenario == "foreign-progress" {
					table = relaypolicy.AttachmentUploadTable
				}
				if _, err := tx.ExecContext(ctx, "PRAGMA defer_foreign_keys=ON"); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.ExecContext(ctx, "UPDATE main."+table+" SET generation_id = ?",
					fixture.successor.scope.GenerationID); err != nil {
					t.Fatal(err)
				}
				if err := clearPreviousRelayState(ctx, tx, fixture.previous.scope); !errors.Is(err, errRelayServerAuthorityMismatch) {
					t.Fatalf("reset accepted foreign %s records: %v", table, err)
				}
				return
			}
			if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); err != nil {
				t.Fatal(err)
			}
			var rows int
			for _, table := range []string{relaypolicy.AttachmentTable, relaypolicy.AttachmentUploadTable, relaypolicy.DeviceAttachmentTable} {
				if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM main."+table).Scan(&rows); err != nil || rows != 0 {
					t.Fatalf("reset retained %s metadata: %d, %v", table, rows, err)
				}
			}
			tx := fixture.tx(t)
			defer tx.Rollback()
			member, err := fixture.store.sessionIdentity(ctx, tx, community.Token)
			if err != nil || member.ProfileID != community.Access.ProfileID || member.SessionID != community.Access.SessionID {
				t.Fatalf("attachment reset changed the Community session: %v", err)
			}
		})
	}
}
