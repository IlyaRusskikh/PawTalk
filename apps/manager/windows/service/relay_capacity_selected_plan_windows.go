//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacitySelectedPlan = errors.New("Windows Relay operator plan is unavailable")

const windowsRelayCapacitySelectedPlanLimit = 4096
const windowsRelayCapacitySelectedPlanFile = "relay-capacity-operator-plan.v2.json"
const windowsRelayCapacitySelectedPlanRoot = "pawtalk-relay-capacity-operator-plan"

// The selected record retains the physical budget values, which cannot be
// reconstructed from the protected policy's brokerBudgetDigest after a crash.
// This only validates an operator choice; it never creates Host P or opens DM.
func decodeWindowsRelayCapacitySelectedPlan(raw []byte, relayID, generation string) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > windowsRelayCapacitySelectedPlanLimit ||
		!windowsRelayCapacityRecordHex(relayID, false) || !windowsRelayCapacityRecordHex(generation, false) {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	record, err := windowsRelayCapacityDecodeRecord(raw)
	if err != nil || !windowsRelayCapacityExactFields(record,
		[]string{"schemaVersion", "relayID", "relayGeneration", "limits", "operatorPlan", "brokerBudgets"}) ||
		windowsRelayCapacityRecordString(record, "schemaVersion") != "2" ||
		windowsRelayCapacityRecordString(record, "relayID") != relayID ||
		windowsRelayCapacityRecordString(record, "relayGeneration") != generation {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	limits, ok := record["limits"].(map[string]any)
	if !ok {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	validated, err := windowsRelayCapacityVerifyLimits(limits)
	if err != nil {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	plan, ok := record["operatorPlan"].(map[string]any)
	if !ok || windowsRelayCapacityValidateOperatorPlan(plan, validated) != nil {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	budgetRaw, err := json.Marshal(record["brokerBudgets"])
	if err != nil || !validWindowsRelayCapacityBrokerBudgets(budgetRaw) ||
		windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw) !=
			windowsRelayCapacityRecordString(plan, "brokerBudgetDigest") {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	budgets := record["brokerBudgets"].(map[string]any)
	device := budgets["device"].(map[string]any)
	first := budgets["firstContact"].(map[string]any)
	streamHash := sha256.Sum256([]byte("pawtalk-mailbox-stream\x00" + relayID + "\x00" + generation))
	if windowsRelayCapacityRecordString(device, "streamID") != "PAWTALK_MAILBOX_"+hex.EncodeToString(streamHash[:]) {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	for _, name := range []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "resolutions"} {
		friend := plan["friendRequest"].(map[string]any)
		if windowsRelayCapacityRecordString(first, name) != windowsRelayCapacityRecordString(friend, name) {
			return nil, errWindowsRelayCapacitySelectedPlan
		}
	}
	read := func(node map[string]any, name string) (uint64, bool) {
		return windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(node, name), true)
	}
	deviceBytes, a := read(device, "maxBytes")
	deviceRecords, b := read(device, "maxRecords")
	overhead, c := read(device, "payloadOverheadBytes")
	marker, d := read(device, "markerBytes")
	firstBytes, e := read(first, "maxReservedBytes")
	reservations, f := read(first, "maxReservations")
	retained, g := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(first, "maxRetainedReservations"), false)
	if !a || !b || !c || !d || !e || !f || !g || overhead >= deviceBytes || marker > deviceBytes ||
		deviceRecords < reservations || deviceRecords < retained {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	if retained < reservations {
		retained = reservations
	}
	if windowsRelayCapacityRecordString(first, "resolutions") == "1" {
		if retained > windowsRelayCapacityMaxInteger/2 {
			return nil, errWindowsRelayCapacitySelectedPlan
		}
		retained *= 2
	}
	reservationHigh, reservationCharge := bits.Mul64(reservations, overhead)
	markerHigh, markerCharge := bits.Mul64(retained, marker)
	if reservationHigh != 0 || markerHigh != 0 ||
		reservationCharge > windowsRelayCapacityMaxInteger || markerCharge > windowsRelayCapacityMaxInteger {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	physical := deviceBytes
	for _, charge := range []uint64{firstBytes, reservationCharge, markerCharge} {
		var carry uint64
		physical, carry = bits.Add64(physical, charge, 0)
		if carry != 0 || physical > windowsRelayCapacityMaxInteger {
			return nil, errWindowsRelayCapacitySelectedPlan
		}
	}
	checkpoint := plan["checkpoint"].(map[string]any)
	checkpointBytes, ok := read(checkpoint, "maxBrokerBytes")
	if !ok || physical < validated["maxQueuedBytes"] || physical > checkpointBytes {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	return record, nil
}

// Host-owned selection is write-once for the first policy. A lost response
// permits only an exact retry. Any torn file remains evidence and fails closed.
// The caller must separately authenticate the elevated operator and current F.
func stageWindowsRelayCapacitySelectedPlan(lease *windowsRelayHostOperationLease,
	owner *windows.SID, policy *windowsRelayCapacityPolicyJournal,
	raw []byte, relayID, generation string) error {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		policy == nil || policy.control != lease.control || policy.owner == nil || !policy.owner.Equals(owner) {
		return errWindowsRelayCapacitySelectedPlan
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !current.User.Sid.Equals(owner) {
		return errWindowsRelayCapacitySelectedPlan
	}
	selected, err := decodeWindowsRelayCapacitySelectedPlan(raw, relayID, generation)
	if err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	if _, err := windowsRelayResourcesCheckpointLimits(selected); err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	state, _, err := policy.storageState()
	if err != nil || state != "EMPTY" {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacitySelectedPlanRoot)
	if !ok {
		return errWindowsRelayCapacitySelectedPlan
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		if err := windowsRelayCapacityCreateRoot(root, owner); err != nil {
			return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
		}
	} else if err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	rootHandle, err := windowsRelayCapacityOpenProtected(root, owner, true, true)
	if err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	defer windows.CloseHandle(rootHandle)
	path := filepath.Join(root, windowsRelayCapacitySelectedPlanFile)
	if existing, err := windowsRelayCapacityReadProtected(path, owner, windowsRelayCapacitySelectedPlanLimit); err == nil {
		if !bytes.Equal(existing, raw) {
			return errWindowsRelayCapacitySelectedPlan
		}
		return nil
	} else if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayCapacitySelectedPlan
	}
	if err := windowsRelayCapacityCreateProtected(path, owner, raw); err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	if err := windows.FlushFileBuffers(rootHandle); err != nil {
		return errors.Join(errWindowsRelayCapacitySelectedPlan, err)
	}
	stored, err := windowsRelayCapacityReadProtected(path, owner, windowsRelayCapacitySelectedPlanLimit)
	if err != nil || !bytes.Equal(stored, raw) {
		return errWindowsRelayCapacitySelectedPlan
	}
	return nil
}

func readWindowsRelayCapacitySelectedPlan(control string, owner *windows.SID,
	relayID, generation string) (map[string]any, error) {
	if owner == nil || !owner.IsValid() {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	root, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacitySelectedPlanRoot)
	if !ok {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	rootHandle, err := windowsRelayCapacityOpenProtected(root, owner, true, false)
	if err != nil {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	defer windows.CloseHandle(rootHandle)
	raw, err := windowsRelayCapacityReadProtected(filepath.Join(root, windowsRelayCapacitySelectedPlanFile),
		owner, windowsRelayCapacitySelectedPlanLimit)
	if err != nil {
		return nil, errWindowsRelayCapacitySelectedPlan
	}
	return decodeWindowsRelayCapacitySelectedPlan(raw, relayID, generation)
}
