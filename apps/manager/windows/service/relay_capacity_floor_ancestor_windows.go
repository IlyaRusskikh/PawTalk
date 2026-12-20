//go:build windows

package main

import (
	"bytes"
	"errors"

	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayCapacityFloorAncestor = errors.New("Relay capacity F ancestry is unavailable")

// The caller must obtain snapshot from readHostVerifiedSnapshot while holding
// the Host operation lock. A matching historical head is useful only if every
// later committed floor state stays in the same generation and never rewinds.
func windowsRelayCapacityProveFloorAncestor(snapshot windowsRelayFloorSnapshot,
	project, relayID, generation string, anchor map[string]any) (relayfloor.Floor, error) {
	denied := relayfloor.Floor{}
	if snapshot.state != windowsRelayFloorClean || len(snapshot.records) == 0 ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(anchor, "anchorFOperation"), false) ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(anchor, "anchorFHead"), false) {
		return denied, errWindowsRelayCapacityFloorAncestor
	}
	revision, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(anchor, "anchorFRevision"), true)
	if !ok {
		return denied, errWindowsRelayCapacityFloorAncestor
	}
	want := relayfloor.Head{Revision: revision,
		Operation: windowsRelayCapacityRecordString(anchor, "anchorFOperation"),
		Digest:    windowsRelayCapacityRecordString(anchor, "anchorFHead")}
	matched := false
	var previous relayfloor.Head
	var lastRaw []byte
	var latest relayfloor.Floor
	for index, record := range snapshot.records {
		if record.Phase != "BASELINE" && record.Phase != "APPLIED" {
			continue
		}
		afterRaw := record.AfterRaw
		if record.Phase == "APPLIED" {
			if index == 0 || snapshot.records[index-1].Phase != "INTENT" {
				return denied, errWindowsRelayCapacityFloorAncestor
			}
			afterRaw = snapshot.records[index-1].AfterRaw
		}
		floor, err := relayfloor.Decode(afterRaw)
		if err != nil {
			return denied, errWindowsRelayCapacityFloorAncestor
		}
		head := floor.Authority.Committed
		if !matched && floor.Project == project && floor.Authority.RelayID == relayID &&
			floor.Authority.Generation == generation && head == want && floor.Authority.Pending == nil {
			matched = true
		}
		if matched {
			if floor.Project != project || floor.Authority.RelayID != relayID ||
				floor.Authority.Generation != generation ||
				floor.Authority.GenesisAvailable != nil || floor.Authority.Quarantined != nil ||
				floor.Authority.Reset != nil ||
				previous.Revision != 0 && (head.Revision < previous.Revision ||
					head.Revision == previous.Revision && head != previous) {
				return denied, errWindowsRelayCapacityFloorAncestor
			}
			previous = head
		}
		latest, lastRaw = floor, afterRaw
	}
	if !matched || !bytes.Equal(lastRaw, snapshot.raw) || latest.Authority.Pending != nil ||
		latest.Authority.Committed.Revision < revision {
		return denied, errWindowsRelayCapacityFloorAncestor
	}
	return latest, nil
}
