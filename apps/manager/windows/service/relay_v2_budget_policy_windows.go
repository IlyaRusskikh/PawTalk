//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

var errWindowsRelayV2BudgetPolicy = errors.New("F7 split requires an exact Host-selected capacity plan")

var windowsRelayV2BudgetFields = []string{"streamID", "maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"}
var windowsRelayV2PolicyFields = []string{"previousV1", "nextV1", "v2", "mailboxBytes",
	"queueMaxReservations", "queueMaxRetainedReservations", "queueMaxReservedBytes",
	"firstContactBytes", "totalStoreBytes", "authorityEvidenceBytes"}

func windowsRelayV2EvidenceDecimal(value any) (int64, bool) {
	if value == "0" {
		return 0, true
	}
	n, ok := windowsRelayV2PositiveDecimal(value)
	return n, ok && n <= 1<<53-1
}

func windowsRelayV2PositiveDecimal(value any) (int64, bool) {
	text, ok := value.(string)
	if !ok || len(text) == 0 || text[0] < '1' || text[0] > '9' {
		return 0, false
	}
	for _, digit := range text[1:] {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil && n > 0
}

func windowsRelayV2Stream(relayID, generation string, v2 bool) string {
	domain, prefix := "pawtalk-mailbox-stream", "PAWTALK_MAILBOX_"
	if v2 {
		domain, prefix = "pawtalk-mailbox-v2-stream", "PAWTALK_MAILBOX_V2_"
	}
	digest := sha256.Sum256([]byte(strings.Join([]string{domain, relayID, generation}, "\x00")))
	return prefix + hex.EncodeToString(digest[:])
}

func windowsRelayV2BudgetFieldsOf(value any, stream string) ([]string, int64, int64, error) {
	object, ok := value.(map[string]any)
	if !ok || !windowsRelayCapacityExactFields(object, windowsRelayV2BudgetFields) || object["streamID"] != stream {
		return nil, 0, 0, errWindowsRelayV2BudgetPolicy
	}
	fields := []string{stream}
	values := make([]int64, 0, 4)
	for _, name := range windowsRelayV2BudgetFields[1:] {
		n, valid := windowsRelayV2PositiveDecimal(object[name])
		if !valid {
			return nil, 0, 0, errWindowsRelayV2BudgetPolicy
		}
		values = append(values, n)
		fields = append(fields, strconv.FormatInt(n, 10))
	}
	if values[2] >= values[1] || values[3] > values[1] {
		return nil, 0, 0, errWindowsRelayV2BudgetPolicy
	}
	return fields, values[0], values[1], nil
}

// This is the Server's NUL-delimited DeviceMailboxBudgetSplitDigest frame.
// It authenticates a selected plan; it never grants permission to execute it.
func windowsRelayV2BudgetSplitDigest(relayID, generation string, policy map[string]any) (string, error) {
	if !windowsRelayLaunchHex(relayID, 64) || !windowsRelayLaunchHex(generation, 64) ||
		!windowsRelayCapacityExactFields(policy, windowsRelayV2PolicyFields) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	fields := []string{"pawtalk-relay-v2-budget-policy-v2", relayID, generation}
	v1 := windowsRelayV2Stream(relayID, generation, false)
	priorBudget, _, _, priorErr := windowsRelayV2BudgetFieldsOf(policy["previousV1"], v1)
	nextBudget, _, _, nextErr := windowsRelayV2BudgetFieldsOf(policy["nextV1"], v1)
	if priorErr != nil || nextErr != nil || !slices.Equal(priorBudget, nextBudget) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	for _, part := range []struct {
		name, stream string
	}{{"previousV1", v1}, {"nextV1", v1}, {"v2", windowsRelayV2Stream(relayID, generation, true)}} {
		budget, _, _, err := windowsRelayV2BudgetFieldsOf(policy[part.name], part.stream)
		if err != nil {
			return "", errWindowsRelayV2BudgetPolicy
		}
		fields = append(fields, budget...)
	}
	var totals [6]int64
	for index, name := range windowsRelayV2PolicyFields[3 : len(windowsRelayV2PolicyFields)-1] {
		value, ok := windowsRelayV2PositiveDecimal(policy[name])
		if !ok {
			return "", errWindowsRelayV2BudgetPolicy
		}
		totals[index] = value
		fields = append(fields, strconv.FormatInt(value, 10))
	}
	evidence, ok := windowsRelayV2EvidenceDecimal(policy["authorityEvidenceBytes"])
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	fields = append(fields, strconv.FormatInt(evidence, 10))
	_, nextRecords, nextBytes, nextErr := windowsRelayV2BudgetFieldsOf(policy["nextV1"], v1)
	_, v2Records, v2Bytes, v2Err := windowsRelayV2BudgetFieldsOf(policy["v2"], windowsRelayV2Stream(relayID, generation, true))
	if nextErr != nil || v2Err != nil || nextBytes > totals[0] || v2Bytes != totals[0]-nextBytes ||
		totals[0] >= totals[5] || totals[4] != totals[5]-totals[0] ||
		totals[1] > totals[2] || nextRecords > totals[2] || v2Records > totals[2]-nextRecords {
		return "", errWindowsRelayV2BudgetPolicy
	}
	digest := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(digest[:]), nil
}
