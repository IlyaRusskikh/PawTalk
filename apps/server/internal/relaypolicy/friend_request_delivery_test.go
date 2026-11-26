package relaypolicy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

type deliveryTestReader struct {
	t       *testing.T
	key     string
	bound   int64
	request FriendRequestBrokerDelivery
	calls   int
	before  func(context.Context) error
}

func (reader *deliveryTestReader) Get(ctx context.Context, key string, sequence uint64, maxBytes int64) (*FriendRequestBrokerDelivery, error) {
	reader.calls++
	if key != reader.key || sequence != 41 || maxBytes != reader.bound {
		reader.t.Errorf("broker read did not use the published key, sequence and byte bound")
	}
	if reader.before != nil {
		if err := reader.before(ctx); err != nil {
			return nil, err
		}
	}
	result := reader.request
	return &result, nil
}

type deliveryTestGate struct {
	scope        FriendCodeScope
	device       string
	authority    FriendRequestRecipientAuthority
	disabled     bool
	holdErr      error
	holdFor      time.Duration
	heldDeadline time.Time
	lastDeadline time.Time
	checks       int
	holds        int
	releases     int
	held         bool
}

func (gate *deliveryTestGate) CheckRecipient(ctx context.Context, _ *sql.Tx, scope FriendCodeScope, target FriendRequestDeliveryTarget) (FriendRequestRecipientAuthority, error) {
	gate.checks++
	gate.lastDeadline, _ = ctx.Deadline()
	if scope != gate.scope || target.RecipientDeviceID != gate.device || gate.disabled {
		return FriendRequestRecipientAuthority{}, ErrFriendRequestDeliveryDenied
	}
	return gate.authority, nil
}

func (gate *deliveryTestGate) HoldDelivery(ctx context.Context, _ FriendCodeScope, _ FriendRequestDeliveryTarget) (context.Context, func(), error) {
	gate.holds++
	if gate.holdErr != nil {
		return nil, nil, gate.holdErr
	}
	held, cancel := context.WithTimeout(ctx, gate.holdFor)
	gate.heldDeadline, _ = held.Deadline()
	gate.held = true
	return held, func() {
		cancel()
		gate.releases++
		gate.held = false
	}, nil
}

type deliveryTestFixture struct {
	db       *sql.DB
	now      time.Time
	scope    FriendCodeScope
	envelope FriendRequestEnvelope
	target   FriendRequestDeliveryTarget
	reader   *deliveryTestReader
	gate     *deliveryTestGate
	grantID  string
}

func newDeliveryTestFixture(t *testing.T, publish bool) *deliveryTestFixture {
	t.Helper()
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	admission := reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	fixture := &deliveryTestFixture{db: db, now: now, scope: scope, envelope: envelope, grantID: issue.IssuerGrantID,
		target: FriendRequestDeliveryTarget{RequesterID: envelope.RequesterID, RequestID: envelope.RequestID,
			RecipientID: envelope.RecipientID, RecipientDeviceID: "recipient-device"},
		gate: &deliveryTestGate{scope: scope, device: "recipient-device", holdFor: 30 * time.Second,
			authority: FriendRequestRecipientAuthority{GrantID: issue.IssuerGrantID, ExpiresAt: now.Add(time.Hour)}}}
	broker := &publicationTestBroker{}
	if publish {
		if sequence, err := PublishReservedFriendRequest(t.Context(), db, broker, scope, fixture.clock, envelope); sequence != 41 || err != nil {
			t.Fatalf("publish fixture = (%d, %v)", sequence, err)
		}
	}
	fixture.reader = &deliveryTestReader{t: t, key: broker.key, bound: int64(len(envelope.Ciphertext)), request: FriendRequestBrokerDelivery{
		Sequence: 41, Ciphertext: bytes.Clone(envelope.Ciphertext), ExpiresAt: admission.ExpiresAt,
	}}
	return fixture
}

func (fixture *deliveryTestFixture) clock() time.Time { return fixture.now }

func (fixture *deliveryTestFixture) dispatch(ctx context.Context, send func(context.Context, []byte, time.Time) error) error {
	return DispatchPublishedFriendRequest(ctx, fixture.db, fixture.reader, fixture.gate, fixture.scope,
		fixture.clock, fixture.target, send)
}

func TestRelayFriendRequestDeliveryDenialsBeforeRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		publish bool
		change  func(*testing.T, *deliveryTestFixture)
		want    error
	}{
		{"absent", true, func(_ *testing.T, f *deliveryTestFixture) { f.target.RequestID = "unknown-request" }, ErrFriendRequestDeliveryDenied},
		{"unpublished", false, func(*testing.T, *deliveryTestFixture) {}, ErrFriendRequestNotPublished},
		{"address required", true, func(_ *testing.T, f *deliveryTestFixture) { f.target.RequireAddress = true }, ErrFriendRequestDeliveryDenied},
		{"wrong recipient", true, func(_ *testing.T, f *deliveryTestFixture) { f.target.RecipientID = "other-recipient" }, ErrFriendRequestDeliveryDenied},
		{"wrong device", true, func(_ *testing.T, f *deliveryTestFixture) { f.target.RecipientDeviceID = "other-device" }, ErrFriendRequestDeliveryDenied},
		{"old generation", true, func(_ *testing.T, f *deliveryTestFixture) { f.scope.GenerationID = "old-generation" }, ErrFriendRequestDeliveryDenied},
		{"different active grant", true, func(t *testing.T, f *deliveryTestFixture) {
			addFriendCodeGrant(t, f.db, f.now, "other-grant", f.target.RecipientID)
			f.gate.authority.GrantID = "other-grant"
		}, ErrFriendRequestDeliveryDenied},
		{"expired session", true, func(_ *testing.T, f *deliveryTestFixture) { f.gate.authority.ExpiresAt = f.now }, ErrFriendRequestDeliveryDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDeliveryTestFixture(t, tc.publish)
			tc.change(t, fixture)
			sent := 0
			err := fixture.dispatch(t.Context(), func(context.Context, []byte, time.Time) error { sent++; return nil })
			if !errors.Is(err, tc.want) || fixture.reader.calls != 0 || fixture.gate.holds != 0 || sent != 0 {
				t.Fatalf("dispatch = %v, want %v before broker read, gate or send", err, tc.want)
			}
		})
	}
}

func TestRelayFriendRequestDeliveryVerifiesBrokerEnvelope(t *testing.T) {
	fixture := newDeliveryTestFixture(t, true)
	valid := fixture.reader.request
	for _, tc := range []struct {
		name   string
		mutate func(*FriendRequestBrokerDelivery)
	}{
		{"sequence", func(record *FriendRequestBrokerDelivery) { record.Sequence++ }},
		{"size", func(record *FriendRequestBrokerDelivery) { record.Ciphertext = record.Ciphertext[1:] }},
		{"digest", func(record *FriendRequestBrokerDelivery) {
			record.Ciphertext = bytes.Clone(record.Ciphertext)
			record.Ciphertext[0] ^= 1
		}},
		{"expiry", func(record *FriendRequestBrokerDelivery) { record.ExpiresAt = record.ExpiresAt.Add(time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.reader.t = t
			fixture.reader.request = valid
			tc.mutate(&fixture.reader.request)
			err := fixture.dispatch(t.Context(), func(context.Context, []byte, time.Time) error {
				t.Error("mismatched broker record reached send")
				return nil
			})
			if !errors.Is(err, ErrFriendRequestBrokerConflict) || fixture.gate.holds != 0 {
				t.Fatalf("dispatch = %v, holds %d", err, fixture.gate.holds)
			}
		})
	}
	if fixture.reader.calls != 4 {
		t.Fatalf("broker reads = %d, want 4", fixture.reader.calls)
	}
	expectFriendRequestPublications(t, fixture.db, 1, 41)
}

func TestRelayFriendRequestDeliveryRechecksAfterBlockedBrokerRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*deliveryTestGate)
		releases int
	}{
		{"recipient revoked", func(g *deliveryTestGate) { g.disabled = true }, 1},
		{"session grant replaced", func(g *deliveryTestGate) { g.authority.GrantID = "other-grant" }, 1},
		{"generation gate refuses handoff", func(g *deliveryTestGate) { g.holdErr = ErrFriendRequestDeliveryDenied }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDeliveryTestFixture(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reading, resume := make(chan struct{}), make(chan struct{})
			fixture.reader.before = func(ctx context.Context) error {
				close(reading)
				select {
				case <-resume:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			result := make(chan error, 1)
			go func() {
				result <- fixture.dispatch(ctx, func(context.Context, []byte, time.Time) error {
					return errors.New("send ran after authorization changed")
				})
			}()
			select {
			case <-reading:
				tc.change(fixture.gate)
				close(resume)
			case <-ctx.Done():
				t.Fatal("dispatch failed to enter broker read")
			}
			var err error
			select {
			case err = <-result:
			case <-ctx.Done():
				t.Fatal("dispatch did not finish after broker resumed")
			}
			if !errors.Is(err, ErrFriendRequestDeliveryDenied) || fixture.gate.held ||
				fixture.gate.releases != tc.releases || fixture.gate.holds != 1 {
				t.Fatalf("dispatch = %v, gate held=%t, holds=%d releases=%d", err, fixture.gate.held, fixture.gate.holds, fixture.gate.releases)
			}
			expectFriendRequestPublications(t, fixture.db, 1, 41)
		})
	}
}

func TestRelayFriendRequestDeliveryRechecksSessionExpiryAtHandoff(t *testing.T) {
	for _, expireOnCall := range []int{2, 3} {
		fixture := newDeliveryTestFixture(t, true)
		fixture.gate.authority.ExpiresAt = fixture.now.Add(time.Second)
		calls := 0
		clock := func() time.Time {
			calls++
			if calls >= expireOnCall {
				return fixture.gate.authority.ExpiresAt
			}
			return fixture.now
		}
		err := DispatchPublishedFriendRequest(t.Context(), fixture.db, fixture.reader, fixture.gate, fixture.scope,
			clock, fixture.target, func(context.Context, []byte, time.Time) error {
				t.Error("expired session reached send")
				return nil
			})
		if !errors.Is(err, ErrFriendRequestDeliveryDenied) || fixture.reader.calls != 1 ||
			fixture.gate.releases != 1 || fixture.gate.held {
			t.Fatalf("on clock sample %d: dispatch = %v, reads %d, releases %d", expireOnCall, err, fixture.reader.calls, fixture.gate.releases)
		}
		expectFriendRequestPublications(t, fixture.db, 1, 41)
	}
}

func TestRelayFriendRequestDeliveryHandoffUsesAuthorizationDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name    string
		session time.Duration
		proof   time.Duration
		caller  time.Duration
	}{
		{"session expiry", time.Second, 20 * time.Second, 20 * time.Second},
		{"host proof expiry", time.Hour, time.Second, 20 * time.Second},
		{"incoming deadline", time.Hour, 20 * time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDeliveryTestFixture(t, true)
			fixture.gate.authority.ExpiresAt = fixture.now.Add(tc.session)
			fixture.gate.holdFor = tc.proof
			ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
			defer cancel()
			err := fixture.dispatch(ctx, func(handoff context.Context, _ []byte, expiry time.Time) error {
				deadline, ok := handoff.Deadline()
				if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > time.Second {
					t.Errorf("handoff has %v remaining, want at most one second", remaining)
				}
				if !fixture.gate.lastDeadline.Equal(fixture.gate.heldDeadline) || deadline.After(fixture.gate.heldDeadline) {
					t.Error("final authorization and send did not inherit held deadline")
				}
				if !expiry.Equal(fixture.reader.request.ExpiresAt) {
					t.Error("authorization deadline changed persisted envelope expiry")
				}
				return nil
			})
			if err != nil || fixture.gate.releases != 1 {
				t.Fatalf("dispatch = %v, releases %d", err, fixture.gate.releases)
			}
		})
	}
}

func TestRelayFriendRequestDeliveryReleasesExpiredHostHold(t *testing.T) {
	fixture := newDeliveryTestFixture(t, true)
	fixture.gate.holdFor = 0
	err := fixture.dispatch(t.Context(), func(context.Context, []byte, time.Time) error {
		t.Error("expired host hold reached send")
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || fixture.gate.checks != 1 ||
		fixture.gate.releases != 1 || fixture.gate.held {
		t.Fatalf("dispatch = %v, recipient checks %d, gate releases %d", err, fixture.gate.checks, fixture.gate.releases)
	}
	expectFriendRequestPublications(t, fixture.db, 1, 41)
}

func TestRelayFriendRequestDeliveryRejectsExpiredOrRevokedGrantAfterRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(context.Context, *deliveryTestFixture) error
	}{
		{"expiry", func(_ context.Context, f *deliveryTestFixture) error { f.now = f.reader.request.ExpiresAt; return nil }},
		{"profile grant revoked", func(ctx context.Context, f *deliveryTestFixture) error {
			return grantTxn(ctx, f.db, func(tx *sql.Tx) error {
				return Revoke(ctx, tx, f.now, Revocation{GrantID: f.grantID})
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newDeliveryTestFixture(t, true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			fixture.reader.before = func(ctx context.Context) error { return tc.change(ctx, fixture) }
			err := fixture.dispatch(ctx, func(context.Context, []byte, time.Time) error {
				t.Error("expired or revoked request reached send")
				return nil
			})
			if !errors.Is(err, ErrFriendCodeUnavailable) || fixture.reader.calls != 1 ||
				fixture.gate.releases != 1 || fixture.gate.held {
				t.Fatalf("dispatch = %v, broker reads %d, releases %d", err, fixture.reader.calls, fixture.gate.releases)
			}
			expectFriendRequestPublications(t, fixture.db, 1, 41)
		})
	}
}

func TestRelayFriendRequestDeliveryHoldsGateWithoutWritingReceipt(t *testing.T) {
	fixture := newDeliveryTestFixture(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	failed := errors.New("fixture transport failed")
	for _, tc := range []struct {
		want       error
		window     time.Duration
		nearExpiry bool
	}{{nil, 5 * time.Second, false}, {failed, 2 * time.Second, true}} {
		if tc.nearExpiry {
			fixture.now = fixture.reader.request.ExpiresAt.Add(-tc.window)
		}
		sends, released := 0, fixture.gate.releases
		err := fixture.dispatch(ctx, func(ctx context.Context, ciphertext []byte, expiry time.Time) error {
			sends++
			if !fixture.gate.held || fixture.gate.releases != released || !bytes.Equal(ciphertext, fixture.envelope.Ciphertext) ||
				!expiry.Equal(fixture.reader.request.ExpiresAt) {
				t.Error("handoff did not hold the gate or preserve exact bytes and absolute expiry")
			}
			deadline, ok := ctx.Deadline()
			if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > tc.window {
				t.Errorf("handoff context has %v remaining, expected a positive deadline at most %v", remaining, tc.window)
			}
			// A writer can acquire the SQLite lock while transport is running.
			if err := grantTxn(ctx, fixture.db, func(*sql.Tx) error { return nil }); err != nil {
				t.Error(err)
			}
			return tc.want
		})
		if !errors.Is(err, tc.want) || sends != 1 || fixture.gate.held || fixture.gate.releases != released+1 {
			t.Fatalf("dispatch = %v, want %v; sends %d, releases %d", err, tc.want, sends, fixture.gate.releases)
		}
		expectFriendRequestCharges(t, fixture.db, 1, 1, int64(len(fixture.envelope.Ciphertext)))
		expectFriendRequestPublications(t, fixture.db, 1, 41)
	}
}
