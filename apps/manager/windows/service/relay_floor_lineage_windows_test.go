//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

const testWindowsFloorProject = "pawtalk-123456789abc"
const testWindowsFloorOperation = "123456789abcdef0123456789abcdef0"

func testWindowsFloorRaw() []byte {
	return []byte(`{"schema":2,"project":"pawtalk-123456789abc","minimumProtocol":2,"authority":{"relayId":"` + strings.Repeat("d", 64) + `","generation":"` + strings.Repeat("a", 64) + `","committed":{"revision":1,"operation":"` + strings.Repeat("b", 64) + `","digest":"` + strings.Repeat("c", 64) + `"},"pending":null}}`)
}

func TestWindowsRelayFloorReadOnlyVerifiedLineage(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("read-only lineage key"))
	before := testWindowsFloorRaw()
	if err := writer.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := writer.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	writer.close()
	reader, err := openWindowsRelayFloorDirectoryReadOnly(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	snapshot, err := reader.readVerifiedSnapshot(key)
	if err != nil || snapshot.state != windowsRelayFloorClean || !bytes.Equal(snapshot.raw, before) {
		t.Fatalf("read-only verified snapshot: %v", err)
	}
	if err := reader.promoteProtocol(testWindowsFloorProject, "abcdef0123456789abcdef0123456789", 3, key); err == nil {
		t.Fatal("read-only snapshot promoted F")
	}
}

func TestWindowsRelayFloorLifecycleIntentCASAppliedRestart(t *testing.T) {
	for _, afterCAS := range []bool{false, true} {
		t.Run(map[bool]string{false: "before CAS", true: "after CAS"}[afterCAS], func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			path := filepath.Join(root, "control")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			key := sha256.Sum256([]byte("synthetic host key"))
			before := testWindowsFloorRaw()
			if err := dir.writeCAS([32]byte{}, before); err != nil {
				t.Fatal(err)
			}
			if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
				func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
				t.Fatal(err)
			}
			command := relayfloor.Command{Kind: relayfloor.Prepare, Project: testWindowsFloorProject,
				RelayID: strings.Repeat("d", 64), Generation: strings.Repeat("a", 64),
				Head:      relayfloor.Head{Revision: 1, Operation: strings.Repeat("b", 64), Digest: strings.Repeat("c", 64)},
				Successor: relayfloor.Head{Revision: 2, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)}}
			operation := "abcdef0123456789abcdef0123456789"
			after, err := relayfloor.Plan(before, command)
			if err != nil {
				t.Fatal(err)
			}
			records, err := dir.readLineage()
			if err != nil {
				t.Fatal(err)
			}
			intent, err := windowsRelayFloorNextRecord(records, "INTENT", operation,
				windowsRelayFloorDigest(before), windowsRelayFloorDigest(after), before, after, key)
			if err != nil {
				t.Fatal(err)
			}
			intent.Command = &command
			intent.MAC, err = windowsRelayFloorRecordMAC(key, intent)
			if err != nil || dir.appendLineage(intent, records, key) != nil {
				t.Fatal("intent was not durable")
			}
			if afterCAS {
				if err := dir.writeCAS(sha256.Sum256(before), after); err != nil {
					t.Fatal(err)
				}
			}
			dir.close()
			dir, err = openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			wrong := command
			wrong.Successor.Digest = strings.Repeat("0", 64)
			if err := dir.applyLifecycle(operation, wrong, key); err == nil {
				t.Fatal("changed retry accepted")
			}
			if err := dir.applyLifecycle("11111111111111111111111111111111", command, key); err == nil {
				t.Fatal("foreign operation completed intent")
			}
			if err := dir.applyLifecycle(operation, command, key); err != nil {
				t.Fatal(err)
			}
			if err := dir.applyLifecycle(operation, command, key); err != nil {
				t.Fatalf("lost reply retry: %v", err)
			}
			confirmed, err := dir.readCurrent()
			if err != nil || !bytes.Equal(confirmed, after) {
				t.Fatal("incorrect F after restart")
			}
			records, err = dir.readLineage()
			if err != nil || len(records) != 3 || records[2].Phase != "APPLIED" {
				t.Fatal("intent was not applied exactly once")
			}
		})
	}
}

func TestWindowsRelayFloorPromotionPlannerRejectsAmbiguousInput(t *testing.T) {
	raw := testWindowsFloorRaw()
	after, err := planWindowsRelayFloorProtocolPromotion(raw, testWindowsFloorProject, testWindowsFloorOperation, 3)
	if err != nil {
		t.Fatal(err)
	}
	var before, promoted map[string]json.RawMessage
	if json.Unmarshal(raw, &before) != nil || json.Unmarshal(after, &promoted) != nil {
		t.Fatal("invalid fixture or output")
	}
	if !bytes.Equal(before["authority"], promoted["authority"]) {
		t.Fatal("authority changed")
	}
	for name, data := range map[string][]byte{
		"duplicate top-level":   []byte(`{"schema":2,"schema":2,"project":"pawtalk-123456789abc","minimumProtocol":2,"authority":{}}`),
		"duplicate nested":      []byte(`{"schema":2,"project":"pawtalk-123456789abc","minimumProtocol":2,"authority":{"pending":null,"pending":null}}`),
		"unknown field":         append(bytes.TrimSuffix(raw, []byte("}")), []byte(`,"unknown":true}`)...),
		"unvalidated authority": []byte(`{"schema":2,"project":"pawtalk-123456789abc","minimumProtocol":2,"authority":{"pending":null}}`),
		"trailing object":       append(append([]byte{}, raw...), []byte(`{}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := planWindowsRelayFloorProtocolPromotion(data, testWindowsFloorProject, testWindowsFloorOperation, 3); err == nil {
				t.Fatal("accepted ambiguous F")
			}
		})
	}
	if _, err := planWindowsRelayFloorProtocolPromotion(raw, testWindowsFloorProject, testWindowsFloorOperation, 4); err == nil {
		t.Fatal("skipped protocol")
	}
	if _, err := planWindowsRelayFloorProtocolPromotion(raw, "pawtalk-aaaaaaaaaaaa", testWindowsFloorOperation, 3); err == nil {
		t.Fatal("foreign project")
	}
}

func TestWindowsRelayFloorLineageRejectsTamperAndFork(t *testing.T) {
	key := sha256.Sum256([]byte("synthetic host key"))
	raw := testWindowsFloorRaw()
	before := windowsRelayFloorDigest(raw)
	baseline, _ := windowsRelayFloorNextRecord(nil, "BASELINE", testWindowsFloorOperation, before, before, raw, raw, key)
	records := []windowsRelayFloorLineageRecord{baseline}
	if err := verifyWindowsRelayFloorLineage(records, key); err != nil {
		t.Fatal(err)
	}
	invalidBase := []byte(`{"schema":2,"project":"pawtalk-123456789abc","minimumProtocol":2,"authority":{}}`)
	invalidHash := windowsRelayFloorDigest(invalidBase)
	invalidBaseline, _ := windowsRelayFloorNextRecord(nil, "BASELINE", testWindowsFloorOperation,
		invalidHash, invalidHash, invalidBase, invalidBase, key)
	if err := verifyWindowsRelayFloorLineage([]windowsRelayFloorLineageRecord{invalidBaseline}, key); err == nil {
		t.Fatal("authenticated but invalid baseline was accepted")
	}
	wrongAfter := bytes.Replace(raw, []byte(`"minimumProtocol":2`), []byte(`"minimumProtocol":4`), 1)
	wrongIntent, _ := windowsRelayFloorNextRecord(records, "INTENT", "abcdef0123456789abcdef0123456789",
		before, windowsRelayFloorDigest(wrongAfter), raw, wrongAfter, key)
	if err := verifyWindowsRelayFloorLineage(append(records, wrongIntent), key); err == nil {
		t.Fatal("authenticated but invalid protocol transition was accepted")
	}
	after, _ := planWindowsRelayFloorProtocolPromotion(raw, testWindowsFloorProject, "abcdef0123456789abcdef0123456789", 3)
	intent, _ := windowsRelayFloorNextRecord(records, "INTENT", "abcdef0123456789abcdef0123456789", before, windowsRelayFloorDigest(after), raw, after, key)
	records = append(records, intent)
	if err := verifyWindowsRelayFloorLineage(records, key); err != nil {
		t.Fatal(err)
	}
	applied, _ := windowsRelayFloorNextRecord(records, "APPLIED", intent.Operation, intent.Before, intent.After, nil, nil, key)
	records = append(records, applied)
	if err := verifyWindowsRelayFloorLineage(records, key); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]windowsRelayFloorLineageRecord){
		"changed original F": func(v []windowsRelayFloorLineageRecord) { v[1].BeforeRaw = []byte("foreign") },
		"changed F":          func(v []windowsRelayFloorLineageRecord) { v[1].AfterRaw = []byte("foreign") },
		"changed operation":  func(v []windowsRelayFloorLineageRecord) { v[2].Operation = testWindowsFloorOperation },
		"forked predecessor": func(v []windowsRelayFloorLineageRecord) { v[1].Prior = before },
		"wrong key":          func(v []windowsRelayFloorLineageRecord) { v[0].MAC = "!" + v[0].MAC[1:] },
	} {
		t.Run(name, func(t *testing.T) {
			clone := append([]windowsRelayFloorLineageRecord(nil), records...)
			for i := range clone {
				clone[i].BeforeRaw = append([]byte(nil), clone[i].BeforeRaw...)
				clone[i].AfterRaw = append([]byte(nil), clone[i].AfterRaw...)
			}
			mutate(clone)
			if err := verifyWindowsRelayFloorLineage(clone, key); err == nil {
				t.Fatal("accepted invalid lineage")
			}
		})
	}
}

func TestWindowsRelayFloorVerifiedSnapshotClassifiesIntentAndRejectsRollback(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	key := sha256.Sum256([]byte("synthetic host key"))
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	check := func(want windowsRelayFloorSnapshotState, raw []byte) {
		t.Helper()
		seen, err := dir.readVerifiedSnapshot(key)
		if err != nil || seen.state != want || !bytes.Equal(seen.raw, raw) {
			t.Fatalf("verified snapshot state=%v raw=%q err=%v", seen.state, seen.raw, err)
		}
	}
	check(windowsRelayFloorClean, before)
	op := "abcdef0123456789abcdef0123456789"
	after, err := planWindowsRelayFloorProtocolPromotion(before, testWindowsFloorProject, op, 3)
	if err != nil {
		t.Fatal(err)
	}
	records, err := dir.readLineage()
	if err != nil {
		t.Fatal(err)
	}
	intent, err := windowsRelayFloorNextRecord(records, "INTENT", op,
		windowsRelayFloorDigest(before), windowsRelayFloorDigest(after), before, after, key)
	if err != nil || dir.appendLineage(intent, records, key) != nil {
		t.Fatal("intent was not durably appended")
	}
	records = append(records, intent)
	check(windowsRelayFloorIntentBefore, before)
	if err := dir.writeCAS(sha256.Sum256(before), after); err != nil {
		t.Fatal(err)
	}
	check(windowsRelayFloorIntentAfter, after)
	if err := dir.completeFloorIntent(records, key); err != nil {
		t.Fatal(err)
	}
	check(windowsRelayFloorClean, after)
	if _, err := dir.readVerifiedSnapshot(sha256.Sum256([]byte("foreign host key"))); err == nil {
		t.Fatal("accepted foreign Host lineage key")
	}
	// Raw CAS alone must not make an older valid F current after APPLIED.
	if err := dir.writeCAS(sha256.Sum256(after), before); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.readVerifiedSnapshot(key); err == nil {
		t.Fatal("accepted old F after authenticated APPLIED")
	}
	if err := dir.promoteProtocol(testWindowsFloorProject, "11111111111111111111111111111111", 4, key); err == nil {
		t.Fatal("promotion bypassed rollback readback")
	}
	if err := os.Remove(filepath.Join(path, windowsRelayFloorFilename)); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.readVerifiedSnapshot(key); err == nil {
		t.Fatal("accepted missing F with retained lineage")
	}
	if err := dir.writeCAS([32]byte{}, after); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(path, windowsRelayFloorLineageFilename)); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.readVerifiedSnapshot(key); err == nil {
		t.Fatal("accepted F without its Host lineage")
	}
}

func TestWindowsRelayFloorNativeIntentCASAppliedRestart(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	key := sha256.Sum256([]byte("synthetic host key"))
	raw := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, raw); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key, func(observed []byte) bool { return bytes.Equal(observed, raw) }); err != nil {
		t.Fatal(err)
	}
	op := "abcdef0123456789abcdef0123456789"
	if err := dir.promoteProtocol(testWindowsFloorProject, op, 3, key); err != nil {
		t.Fatal(err)
	}
	dir.close()
	dir, err = openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := dir.promoteProtocol(testWindowsFloorProject, op, 3, key); err != nil {
		t.Fatalf("lost-response retry: %v", err)
	}
	if err := dir.promoteProtocol(testWindowsFloorProject, op, 4, key); err == nil {
		t.Fatal("same operation with a changed target was accepted as an immediate retry")
	}
	if err := dir.promoteProtocol("pawtalk-aaaaaaaaaaaa", op, 3, key); err == nil {
		t.Fatal("same operation with a changed project was accepted as an immediate retry")
	}
	records, err := dir.readLineage()
	if err != nil || len(records) != 3 || records[1].Phase != "INTENT" || records[2].Phase != "APPLIED" {
		t.Fatalf("records: %v, %v", records, err)
	}
	if err := dir.promoteProtocol(testWindowsFloorProject, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 4, key); err != nil {
		t.Fatal(err)
	}
	if err := dir.promoteProtocol(testWindowsFloorProject, op, 3, key); err == nil {
		t.Fatal("reused old operation")
	}
}

func TestWindowsRelayFloorLineageResolvesExactInterruptedTransition(t *testing.T) {
	for _, afterCAS := range []bool{false, true} {
		name := "before CAS"
		if afterCAS {
			name = "after CAS"
		}
		t.Run(name, func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			path := filepath.Join(root, "control")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			key := sha256.Sum256([]byte("synthetic host key"))
			before := testWindowsFloorRaw()
			if err := dir.writeCAS([32]byte{}, before); err != nil {
				t.Fatal(err)
			}
			if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
				func(observed []byte) bool { return bytes.Equal(observed, before) }); err != nil {
				t.Fatal(err)
			}
			op := "abcdef0123456789abcdef0123456789"
			after, err := planWindowsRelayFloorProtocolPromotion(before, testWindowsFloorProject, op, 3)
			if err != nil {
				t.Fatal(err)
			}
			records, err := dir.readLineage()
			if err != nil {
				t.Fatal(err)
			}
			intent, err := windowsRelayFloorNextRecord(records, "INTENT", op,
				windowsRelayFloorDigest(before), windowsRelayFloorDigest(after), before, after, key)
			if err != nil || dir.appendLineage(intent, records, key) != nil {
				t.Fatal("intent was not durable")
			}
			if afterCAS {
				if err := dir.writeCAS(sha256.Sum256(before), after); err != nil {
					t.Fatal(err)
				}
			}
			dir.close()
			dir, err = openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			if err := dir.promoteProtocol(testWindowsFloorProject, "11111111111111111111111111111111", 3, key); err == nil {
				t.Fatal("a different operation completed the pending intent")
			}
			if err := dir.promoteProtocol(testWindowsFloorProject, op, 4, key); err == nil {
				t.Fatal("a different target completed the pending intent")
			}
			if err := dir.promoteProtocol(testWindowsFloorProject, op, 3, key); err != nil {
				t.Fatal(err)
			}
			committed, err := dir.readCurrent()
			if err != nil || !bytes.Equal(committed, after) {
				t.Fatal("F did not match the original intent")
			}
			records, err = dir.readLineage()
			if err != nil || len(records) != 3 || records[2].Phase != "APPLIED" {
				t.Fatal("intent did not finalize once")
			}
		})
	}
}

func TestWindowsRelayFloorLineageAdvancesPreparedProtocolOnlyOnce(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	key := sha256.Sum256([]byte("synthetic stopped migration Host key"))
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(observed []byte) bool { return bytes.Equal(observed, before) }); err != nil {
		t.Fatal(err)
	}
	if err := dir.promoteProtocol(testWindowsFloorProject, "11111111111111111111111111111111", 3, key); err != nil {
		t.Fatal(err)
	}
	command := relayfloor.Command{Kind: relayfloor.Prepare, Project: testWindowsFloorProject,
		RelayID: strings.Repeat("d", 64), Generation: strings.Repeat("a", 64),
		Head:      relayfloor.Head{Revision: 1, Operation: strings.Repeat("b", 64), Digest: strings.Repeat("c", 64)},
		Successor: relayfloor.Head{Revision: 2, Operation: strings.Repeat("1", 64), Digest: strings.Repeat("2", 64)}}
	if err := dir.applyLifecycle("22222222222222222222222222222222", command, key); err != nil {
		t.Fatal(err)
	}
	command.Kind, command.TargetProtocol = relayfloor.AdvanceProtocol, 4
	if err := dir.applyLifecycle("33333333333333333333333333333333", command, key); err != nil {
		t.Fatal(err)
	}
	dir.close()
	dir, err = openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := dir.applyLifecycle("33333333333333333333333333333333", command, key); err != nil {
		t.Fatalf("exact lost-response retry rejected: %v", err)
	}
	wrong := command
	wrong.TargetProtocol = 5
	if err := dir.applyLifecycle("33333333333333333333333333333333", wrong, key); err == nil {
		t.Fatal("same operation changed its protocol target")
	}
	wc := command
	wc.Successor.Digest = strings.Repeat("3", 64)
	if err := dir.applyLifecycle("33333333333333333333333333333333", wc, key); err == nil {
		t.Fatal("same operation changed its committed successor")
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		t.Fatal(err)
	}
	state, err := relayfloor.Decode(snapshot.raw)
	if err != nil || state.MinimumProtocol != 4 || state.Authority.Pending != nil ||
		state.Authority.Committed != command.Successor {
		t.Fatal("durable Host F advanced without the exact head")
	}
}

func TestWindowsRelayFloorAppendRejectsMissingOrReplacedJournal(t *testing.T) {
	for _, mutation := range []string{"deleted", "replaced with valid foreign baseline"} {
		t.Run(mutation, func(t *testing.T) {
			root := windowsRelayQualifiedTestDirectory(t)
			path := filepath.Join(root, "control")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			key := sha256.Sum256([]byte("synthetic host key"))
			before := testWindowsFloorRaw()
			if err := dir.writeCAS([32]byte{}, before); err != nil {
				t.Fatal(err)
			}
			if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
				func(observed []byte) bool { return bytes.Equal(observed, before) }); err != nil {
				t.Fatal(err)
			}
			records, err := dir.readLineage()
			if err != nil || len(records) != 1 {
				t.Fatalf("baseline: %v, %v", records, err)
			}
			op := "abcdef0123456789abcdef0123456789"
			after, err := planWindowsRelayFloorProtocolPromotion(before, testWindowsFloorProject, op, 3)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := windowsRelayFloorNextRecord(records, "INTENT", op,
				windowsRelayFloorDigest(before), windowsRelayFloorDigest(after), before, after, key)
			if err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(path, windowsRelayFloorLineageFilename)
			switch mutation {
			case "deleted":
				if err := os.Remove(journal); err != nil {
					t.Fatal(err)
				}
			case "replaced with valid foreign baseline":
				foreignOp := "11111111111111111111111111111111"
				foreign, err := windowsRelayFloorNextRecord(nil, "BASELINE", foreignOp,
					windowsRelayFloorDigest(before), windowsRelayFloorDigest(before), before, before, key)
				if err != nil || verifyWindowsRelayFloorLineage([]windowsRelayFloorLineageRecord{foreign}, key) != nil {
					t.Fatal("foreign baseline fixture is invalid")
				}
				replacement, err := windowsRelayFloorLineageBytes([]windowsRelayFloorLineageRecord{foreign})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(journal, replacement, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := dir.appendLineage(intent, records, key); err == nil {
				t.Fatal("append accepted a missing or replaced authenticated prefix")
			}
			current, err := dir.readCurrent()
			if err != nil || !bytes.Equal(current, before) {
				t.Fatal("F changed after rejected append")
			}
		})
	}
}
