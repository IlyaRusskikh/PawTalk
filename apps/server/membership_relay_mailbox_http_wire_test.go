package main

import (
	"strings"
	"testing"
)

func TestRelayMailboxHTTPRejectsAmbiguousOperations(t *testing.T) {
	for _, body := range []string{
		`{"op":"begin","profileId":"p","deviceId":"d","rosterHead":"r","scopes":1,"scopes":2}`,
		`{"op":"begin","profileId":"p","deviceId":"d","rosterHead":"r","scopes":1} {}`,
		`{"op":"begin","profileID":"p","deviceId":"d","rosterHead":"r","scopes":1}`,
		`{"op":"begin","profileId":"p","deviceId":"d","rosterHead":"r","scopes":256}`,
		`{"op":"fetch","senderId":"p","senderDeviceId":"d","envelopeId":"e","digest":"h"}`,
		`{"op":"acknowledge","senderId":"p","senderDeviceId":"d","envelopeId":"e"}`,
		`{"op":"submit","recipientId":"p","recipientDeviceId":"d","envelopeId":"e","expiresAtMs":"10","ciphertext":"YQ=="}`,
		`{"op":"submitFriend","senderId":"impostor","recipientId":"p","requestId":"r","friendCode":"synthetic","expiresAtMs":10,"ciphertext":"YQ=="}`,
		`{"op":"submitFriend","recipientId":"p","requestId":"r","expiresAtMs":10,"ciphertext":"YQ=="}`,
		`{"op":"fetchFriend","senderId":"p","senderDeviceId":"d","requestId":"r"}`,
		`{"op":"pendingFriend","cursor":null,"recipientId":"foreign"}`,
		`{"op":"pendingFriend","cursor":null,"cursor":"other"}`,
		`{"op":"pendingFriend","cursor":123}`,
		`{"op":"issueFriendCode","codeId":"a","recipientId":"foreign"}`,
		`{"op":"issueFriendCode","codeId":"a","friendCode":"chosen"}`,
		`{"op":"issueFriendCode"}`,
		`{"op":"revokeFriendCode","codeId":"a","recipientId":"foreign"}`,
		`{"op":"revokeFriendCode","codeId":"a","codeId":"b"}`,
		`{"op":"revokeFriendCode"}`,
		`{"op":"publishPreKey","proof":{},"profileId":"foreign"}`,
		`{"op":"publishPreKey","proof":{},"proof":{}}`,
		`{"op":"publishPreKey"}`,
		`{"op":"claimPreKey","recipientId":"p","recipientDeviceId":"d","requestId":"r","friendCode":"b","requesterId":"forged"}`,
		`{"op":"claimPreKey","recipientId":"p","requestId":"r","friendCode":"b"}`,
		`{"op":"claimPreKey","recipientId":"p","recipientDeviceId":"d","requestId":"r","friendCode":"b","friendCode":"c"}`,
		`{"op":"submitDeviceFriend","recipientId":"p","requestId":"r","friendCode":"c","expiresAtMs":1,"ciphertext":"YQ==","rosterHead":"h","signalPublicKey":"k","signature":"s"}`,
		`{"op":"getFriendIdentity","senderId":"p","requestId":"r","recipientDeviceId":"arbitrary"}`,
		`{"op":"getFriendRosterChain","senderId":"p","requestId":"r","rosterHead":"h","knownHead":"k"}`,
		`{"op":"getFriendRosterChain","senderId":"p","requestId":"r","rosterHead":"h","knownHead":"k","knownRevision":"1"}`,
		`{"op":"getFriendRosterChain","senderId":"p","requestId":"r","rosterHead":"h","knownHead":"k","knownRevision":1,"deviceId":"d"}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"knownHead":"","recipientDeviceId":null}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":null,"knownHead":"","recipientDeviceId":""}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"knownHead":null,"recipientDeviceId":""}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"knownHead":""}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"knownHead":"","recipientDeviceId":"","requesterId":"forged"}`,
		`{"op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"knownRevision":1,"knownHead":"","recipientDeviceId":""}`,
		`{"op":"acknowledgeFriend","senderId":"s","requestId":"r"}`,
		`{"op":"acknowledgeFriend","senderId":"s","requestId":"r","digest":"d","recipientDeviceId":"d"}`,
		`{"op":"submitFriendResolution","requesterId":"s","requestId":"r","expiresAtMs":5,"ciphertext":"YQ==","accept":true}`,
		`{"op":"submitFriendResolution","senderId":"s","requestId":"r","expiresAtMs":5,"ciphertext":"YQ=="}`,
		`{"op":"fetchFriendResolution","requesterId":"s","requestId":"r"}`,
		`{"op":"acknowledgeFriendResolution","requestId":"r"}`,
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err == nil {
			t.Fatalf("accepted malformed operation %s", body)
		}
	}
	request, err := readRelayMailboxHTTPRequest(strings.NewReader(`{"senderId":"p","op":"fetch","senderDeviceId":"d","envelopeId":"e"}`))
	if err != nil || request.senderID != "p" || request.senderDeviceID != "d" || request.envelopeID != "e" {
		t.Fatalf("could not parse exact request schema: %v", err)
	}
	request, err = readRelayMailboxHTTPRequest(strings.NewReader(`{"op":"getFriendRosterChain","senderId":"p","requestId":"r","rosterHead":"h","knownHead":"k","knownRevision":1}`))
	if err != nil || request.knownRevision != 1 || request.knownHead != "k" || request.rosterHead != "h" {
		t.Fatalf("could not parse exact roster chain request: %v", err)
	}
	request, err = readRelayMailboxHTTPRequest(strings.NewReader(`{"knownHead":"","op":"getFriendTarget","recipientId":"p","friendCode":"c","requestId":"r","knownRevision":0,"recipientDeviceId":""}`))
	if err != nil || request.op != "getFriendTarget" || request.recipientID != "p" || request.friendCode != "c" ||
		request.requestID != "r" || request.knownRevision != 0 || request.knownHead != "" || request.recipientDeviceID != "" {
		t.Fatalf("could not parse exact target discovery schema: %v", err)
	}
}
