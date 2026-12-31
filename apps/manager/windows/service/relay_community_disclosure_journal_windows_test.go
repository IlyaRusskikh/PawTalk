//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsCommunityDisclosureJournalRejectsPartialAndAmbiguousRecords(t *testing.T) {
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	armed := windowsCommunityDisclosureRecord{Schema: 1, Index: 1, Scope: scope,
		Phase: "armed", OperationID: strings.Repeat("5", 64)}
	armed.Digest = armed.digest()
	head := &windowsCommunityDisclosureHead{Sequence: 1, OperationID: armed.OperationID,
		AuthorityDigest: strings.Repeat("6", 64)}
	active := armed
	active.Index, active.PreviousDigest, active.OperationID = 2, armed.Digest, ""
	active.Phase, active.Committed, active.RuntimeID = "clean", head, strings.Repeat("7", 32)
	active.Digest = active.digest()
	prepared := active
	prepared.Index, prepared.PreviousDigest, prepared.Phase = 3, active.Digest, "prepared"
	prepared.Pending = &windowsCommunityDisclosurePending{NextSequence: 2, OperationID: strings.Repeat("8", 64)}
	prepared.Digest = prepared.digest()
	encode := func(records ...windowsCommunityDisclosureRecord) []byte {
		t.Helper()
		var wire []byte
		for _, record := range records {
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			wire = binary.BigEndian.AppendUint32(wire, uint32(len(raw)))
			wire = append(wire, raw...)
		}
		return wire
	}
	for _, candidate := range []struct {
		name string
		wire []byte
		want string
	}{
		{"armed", encode(armed), "armed"},
		{"active", encode(armed, active), "clean"},
		{"prepared", encode(armed, active, prepared), "prepared"},
	} {
		record, err := windowsCommunityDisclosureDecodeJournal(candidate.wire)
		if err != nil || record.Phase != candidate.want {
			t.Fatalf("%s: %v %+v", candidate.name, err, record)
		}
	}
	for name, wire := range map[string][]byte{
		"empty":                     nil,
		"partial header":            encode(armed)[:2],
		"partial record":            encode(armed, active)[:len(encode(armed, active))-1],
		"missing intent":            encode(active),
		"skip prepared predecessor": encode(armed, prepared),
		"changed digest": func() []byte {
			candidate := prepared
			candidate.Digest = strings.Repeat("f", 64)
			return encode(armed, active, candidate)
		}(),
	} {
		if _, err := windowsCommunityDisclosureDecodeJournal(wire); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if windowsCommunityDisclosureRecordTransition(prepared, armed) ||
		windowsCommunityDisclosureRecordTransition(armed, prepared) {
		t.Fatal("an ambiguous Host phase reopened")
	}
}

func TestWindowsCommunityDisclosureJournalDurableNativeTransitions(t *testing.T) {
	if _, err := localWindowsRelaySystem(); err != nil {
		t.Skip("requires an installed LocalSystem Manager service")
	}
	control := filepath.Join(t.TempDir(), "pawtalk-manager")
	if err := os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	identity, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	journal, err := newWindowsCommunityDisclosureJournal(control, identity.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	lease := &windowsRelayHostOperationLease{control: control, file: 1}
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	operation := strings.Repeat("5", 64)
	if err := journal.arm(lease, scope, operation); err != nil {
		t.Fatalf("native Host journal durability unavailable: %v", err)
	}
	if err := journal.arm(lease, scope, operation); err == nil {
		t.Fatal("second first-activation accepted")
	}
	request := windowsCommunityDisclosureHostRequest{Action: "activate", Scope: scope,
		RuntimeID: strings.Repeat("7", 32), Head: &windowsCommunityDisclosureHead{
			Sequence: 1, OperationID: operation, AuthorityDigest: strings.Repeat("6", 64)}}
	verified := func(context.Context, windowsCommunityDisclosureScope, windowsCommunityDisclosureHead) error {
		return nil
	}
	if err := journal.transition(context.Background(), lease, request, verified); err != nil {
		t.Fatal(err)
	}
	if record, err := journal.read(); err != nil || record.Phase != "clean" || record.RuntimeID != request.RuntimeID {
		t.Fatalf("activated Host record unavailable: %+v %v", record, err)
	}
	activated, err := journal.read()
	if err != nil || journal.transition(context.Background(), lease, request, verified) != nil {
		t.Fatal("same-runtime activation reply recovery failed")
	}
	if repeated, err := journal.read(); err != nil || !reflect.DeepEqual(repeated, activated) {
		t.Fatalf("activation retry changed the durable Host record: %+v %v", repeated, err)
	}
	foreignActivation := request
	foreignActivation.RuntimeID = strings.Repeat("8", 32)
	if journal.transition(context.Background(), lease, foreignActivation, verified) == nil {
		t.Fatal("foreign runtime replayed activation")
	}
	request.Action = "beginRuntime"
	indexBeforeRetry, err := journal.read()
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.transition(context.Background(), lease, request, verified); err != nil {
		t.Fatalf("same live runtime could not recover a lost begin response: %v", err)
	}
	if afterRetry, err := journal.read(); err != nil || !reflect.DeepEqual(afterRetry, indexBeforeRetry) {
		t.Fatalf("exact begin retry appended or changed the Host record: %+v %v", afterRetry, err)
	}
	foreign := request
	foreign.RuntimeID = strings.Repeat("8", 32)
	if err := journal.transition(context.Background(), lease, foreign, verified); err == nil {
		t.Fatal("foreign runtime adopted an active disclosure session")
	}
	if afterForeign, err := journal.read(); err != nil || !reflect.DeepEqual(afterForeign, indexBeforeRetry) {
		t.Fatalf("foreign runtime changed the Host record: %+v %v", afterForeign, err)
	}
	if err := journal.transition(context.Background(), lease, request,
		func(context.Context, windowsCommunityDisclosureScope, windowsCommunityDisclosureHead) error {
			return errors.New("projection changed")
		}); err == nil {
		t.Fatal("same runtime bypassed a failed projection check")
	}
	predecessor := *request.Head
	nextSequence := int64(2)
	prepare := windowsCommunityDisclosureHostRequest{Action: "prepare", Scope: scope,
		RuntimeID: request.RuntimeID, Predecessor: &predecessor,
		NextSequence: &nextSequence, OperationID: strings.Repeat("9", 64)}
	if err := journal.transition(context.Background(), lease, prepare, verified); err != nil {
		t.Fatal(err)
	}
	if err := journal.transition(context.Background(), lease, request, verified); err == nil {
		t.Fatal("same-runtime begin bypassed a prepared authority mutation")
	}
	successor := windowsCommunityDisclosureHead{Sequence: nextSequence, OperationID: prepare.OperationID,
		AuthorityDigest: strings.Repeat("a", 64)}
	finalize := windowsCommunityDisclosureHostRequest{Action: "finalize", Scope: scope,
		RuntimeID: request.RuntimeID, Predecessor: &predecessor, Successor: &successor}
	if err := journal.transition(context.Background(), lease, finalize, verified); err != nil {
		t.Fatal(err)
	}
	if err := journal.transition(context.Background(), lease, request, verified); err == nil {
		t.Fatal("same-runtime begin accepted an old authority head")
	}
	request.Action, request.Head = "endRuntime", nil
	request.Committed = &successor
	if err := journal.transition(context.Background(), lease, request, verified); err != nil {
		t.Fatal(err)
	}
	if record, err := journal.read(); err != nil || record.Phase != "clean" || record.RuntimeID != "" {
		t.Fatalf("clean Host closure unavailable: %+v %v", record, err)
	}
	file, err := os.OpenFile(journal.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte{0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if _, err := journal.read(); err == nil {
		t.Fatal("partial append was treated as clean")
	}
}
