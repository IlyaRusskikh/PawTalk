package relaypolicy

import (
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func TestFriendRequestInboxSkipsUnpublishedAndIsolatesGrant(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	otherGrant := "second-recipient-grant"
	addFriendCodeGrant(t, db, now, otherGrant, issue.RecipientID)
	limits.MaxStoredCodes = FriendRequestInboxPageLimit + 2
	queue := publicationTestQueue()
	queue.MaxReservations = FriendRequestInboxPageLimit + 2
	queue.MaxReservedBytes = queue.MaxReservations * queue.MaxEnvelopeBytes
	envelope := testFriendRequestEnvelope(now)
	for i := 0; i <= FriendRequestInboxPageLimit+1; i++ {
		issue.CodeID = fmt.Sprintf("code-%02d", i)
		envelope.RequestID = fmt.Sprintf("request-%02d", i)
		bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
		reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, nil)
		if i == 0 {
			continue
		}
		if seq, err := PublishReservedFriendRequest(t.Context(), db, &publicationTestBroker{}, scope, func() time.Time { return now }, envelope); err != nil || seq != 41 {
			t.Fatalf("publish request %d = (%d, %v)", i, seq, err)
		}
	}
	err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		read := func(grant string, after FriendRequestInboxKey) ([]FriendRequestInboxItem, *FriendRequestInboxKey, error) {
			return ListPublishedFriendRequests(t.Context(), tx, scope, now, issue.RecipientID, grant, after)
		}
		items, cursor, err := read(otherGrant, FriendRequestInboxKey{})
		if err != nil || len(items) != 0 || cursor != nil {
			t.Fatalf("different grant learned about reservations: (%v, %v, %v)", items, cursor, err)
		}
		items, cursor, err = read(issue.IssuerGrantID, FriendRequestInboxKey{})
		if err != nil || len(items) != FriendRequestInboxPageLimit || items[0].RequestID != "request-01" || cursor == nil || cursor.RequestID != "request-16" {
			t.Fatalf("first page = (%v, %v, %v)", items, cursor, err)
		}
		items, cursor, err = read(issue.IssuerGrantID, *cursor)
		want := FriendRequestInboxItem{FriendRequestInboxKey{envelope.RequesterID, envelope.RequestID}, envelope.QueueExpiresAt.UnixMilli()}
		if err != nil || len(items) != 1 || items[0] != want || cursor != nil {
			t.Fatalf("final page = (%v, %v, %v)", items, cursor, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
