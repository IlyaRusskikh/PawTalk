package main

import (
	"errors"
	"strings"
	"testing"
)

func TestRelayMailboxSubmitRouteRevisionIsOptionalAndExact(t *testing.T) {
	submit := `{"op":"submit","recipientId":"profile","recipientDeviceId":"device","envelopeId":"envelope","expiresAtMs":1,"ciphertext":"AA=="`
	for _, test := range []struct {
		name       string
		field      string
		want       int64
		shouldFail bool
	}{
		{name: "legacy"},
		{name: "fenced", field: `,"routeRevision":1`, want: 1},
		{name: "safe boundary", field: `,"routeRevision":9007199254740991`, want: relayHostSafeInteger},
		{name: "zero", field: `,"routeRevision":0`, shouldFail: true},
		{name: "negative", field: `,"routeRevision":-1`, shouldFail: true},
		{name: "fractional", field: `,"routeRevision":1.5`, shouldFail: true},
		{name: "unsafe integer", field: `,"routeRevision":9007199254740992`, shouldFail: true},
		{name: "null", field: `,"routeRevision":null`, shouldFail: true},
		{name: "string", field: `,"routeRevision":"1"`, shouldFail: true},
		{name: "duplicate", field: `,"routeRevision":1,"routeRevision":2`, shouldFail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := readRelayMailboxHTTPRequest(strings.NewReader(submit + test.field + "}"))
			if test.shouldFail {
				if !errors.Is(err, errRelaySessionDenied) {
					t.Fatalf("expected a denied route revision, got %v", err)
				}
			} else if err != nil || got.routeRevision != test.want {
				t.Fatalf("expected revision %d, got %d (%v)", test.want, got.routeRevision, err)
			}
		})
	}
	for _, input := range []string{
		strings.Replace(submit, `"submit"`, `"submitWithAttachments"`, 1) + `,"attachmentIds":[],"routeRevision":1}`,
		`{"op":"fetch","senderId":"profile","senderDeviceId":"device","envelopeId":"envelope","routeRevision":1}`,
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(input)); !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("non-submit request accepted a revision: %v", err)
		}
	}
}
