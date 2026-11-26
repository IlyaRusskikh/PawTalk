package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"io"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// dispatchFriendRequest is a private transport adapter. The addressed profile
// and device come from the authenticated receive session on conn. The caller
// must own the connection's write side, pass its previous write deadline
// (zero when unset) and frame the payload synchronously on the supplied
// writer. A failed frame write closes the connection. A write cannot settle
// the queue or establish a receipt.
func (gate *relayAuthorityGate) dispatchFriendRequest(ctx context.Context, broker relaypolicy.FriendRequestBrokerReader,
	conn *tls.Conn, credential, requesterID, requestID string, priorWriteDeadline time.Time,
	send func(context.Context, io.Writer, []byte, time.Time) error) error {
	if gate == nil || gate.runtime == nil || broker == nil || send == nil {
		return errRelaySessionDenied
	}
	if !priorWriteDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, priorWriteDeadline)
		defer cancel()
	}
	binding, err := relayConnectionBinding(conn)
	if err != nil {
		return err
	}
	return gate.dispatchBoundFriendRequest(ctx, broker, binding, credential, requesterID, requestID, false,
		func(ctx context.Context, ciphertext []byte, expires time.Time) error {
			return writeRelayTLSFrame(ctx, conn, priorWriteDeadline, func(writer io.Writer) error {
				return send(ctx, writer, ciphertext, expires)
			})
		})
}

// dispatchBoundFriendRequest accepts a binding derived from the connection by
// the caller and keeps recipient authorization through the synchronous handoff.
func (gate *relayAuthorityGate) dispatchBoundFriendRequest(ctx context.Context, broker relaypolicy.FriendRequestBrokerReader,
	binding [32]byte, credential, requesterID, requestID string, requireAddress bool,
	send func(context.Context, []byte, time.Time) error) error {
	if gate == nil || gate.runtime == nil || broker == nil || send == nil || binding == [32]byte{} {
		return errRelaySessionDenied
	}
	delivery := &relayFriendRequestDelivery{gate: gate, binding: binding, credential: credential}
	// Check the independent host proof before accessing the broker. The
	// handoff will repeat this observation after broker I/O.
	err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		delivery.target = relaypolicy.FriendRequestDeliveryTarget{
			RequesterID: requesterID, RequestID: requestID,
			RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID,
			RequireAddress: requireAddress,
		}
		return nil
	})
	if err != nil {
		return err
	}
	return relaypolicy.DispatchPublishedFriendRequest(ctx, gate.authority.db, broker, delivery, gate.authority.scope,
		gate.clock, delivery.target, send)
}

func writeRelayTLSFrame(ctx context.Context, conn *tls.Conn, priorWriteDeadline time.Time,
	send func(io.Writer) error) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return relaypolicy.ErrFriendRequestDeliveryDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
		_ = conn.SetWriteDeadline(priorWriteDeadline)
	}()
	if err := send(struct{ io.Writer }{conn}); err != nil {
		// A partially written TLS frame cannot be replayed on this
		// stream, and TLS permanently rejects writes after a timeout.
		_ = conn.NetConn().Close()
		return err
	}
	return nil
}

// One per dispatch. The final writer reads this observation only while the
// operation holds the room authority fence, including throughout the transport call.
type relayFriendRequestDelivery struct {
	gate        *relayAuthorityGate
	target      relaypolicy.FriendRequestDeliveryTarget
	binding     [32]byte
	credential  string
	observation *verifiedRelayHostObservation
}

func (delivery *relayFriendRequestDelivery) CheckRecipient(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, target relaypolicy.FriendRequestDeliveryTarget) (relaypolicy.FriendRequestRecipientAuthority, error) {
	if scope != delivery.gate.authority.scope || target != delivery.target {
		return relaypolicy.FriendRequestRecipientAuthority{}, relaypolicy.ErrFriendRequestDeliveryDenied
	}
	if delivery.observation != nil {
		gate := delivery.gate
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, *delivery.observation); err != nil {
			return relaypolicy.FriendRequestRecipientAuthority{}, err
		}
	}
	session, err := delivery.gate.runtime.resolveAuthorized(ctx, tx, delivery.credential, delivery.binding, relayRequestReceive)
	if err != nil {
		return relaypolicy.FriendRequestRecipientAuthority{}, err
	}
	if session.Claim.ProfileID != target.RecipientID || session.Claim.DeviceID != target.RecipientDeviceID {
		return relaypolicy.FriendRequestRecipientAuthority{}, relaypolicy.ErrFriendRequestDeliveryDenied
	}
	return relaypolicy.FriendRequestRecipientAuthority{
		GrantID: session.GrantID, ExpiresAt: time.UnixMilli(session.ExpiresMS),
	}, nil
}

func (delivery *relayFriendRequestDelivery) HoldDelivery(ctx context.Context, scope relaypolicy.FriendCodeScope,
	target relaypolicy.FriendRequestDeliveryTarget) (context.Context, func(), error) {
	gate := delivery.gate
	if scope != gate.authority.scope || target != delivery.target {
		return nil, nil, relaypolicy.ErrFriendRequestDeliveryDenied
	}
	bounded, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return nil, nil, err
	}
	delivery.observation = &observation
	return bounded, func() {
		delivery.observation = nil
		release()
	}, nil
}
