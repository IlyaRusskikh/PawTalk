package main

import (
	"encoding/json"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

type relayV2BudgetWire struct {
	StreamID             string `json:"streamID"`
	MaxRecords           string `json:"maxRecords"`
	MaxBytes             string `json:"maxBytes"`
	PayloadOverheadBytes string `json:"payloadOverheadBytes"`
	MarkerBytes          string `json:"markerBytes"`
}

type relayV2PolicyWire struct {
	PreviousV1                   relayV2BudgetWire `json:"previousV1"`
	NextV1                       relayV2BudgetWire `json:"nextV1"`
	V2                           relayV2BudgetWire `json:"v2"`
	MailboxBytes                 string            `json:"mailboxBytes"`
	QueueMaxReservations         string            `json:"queueMaxReservations"`
	QueueMaxRetainedReservations string            `json:"queueMaxRetainedReservations"`
	QueueMaxReservedBytes        string            `json:"queueMaxReservedBytes"`
	FirstContactBytes            string            `json:"firstContactBytes"`
	TotalStoreBytes              string            `json:"totalStoreBytes"`
	AuthorityEvidenceBytes       string            `json:"authorityEvidenceBytes"`
}

func relayV2Decimal(value string) (int64, error) {
	if len(value) == 0 || value[0] < '1' || value[0] > '9' {
		return 0, errRelayServerAuthorityMismatch
	}
	for _, digit := range value[1:] {
		if digit < '0' || digit > '9' {
			return 0, errRelayServerAuthorityMismatch
		}
	}
	return strconv.ParseInt(value, 10, 64)
}

func relayV2NonnegativeDecimal(value string) (int64, error) {
	if value == "0" {
		return 0, nil
	}
	return relayV2Decimal(value)
}

func relayV2BudgetFromWire(w relayV2BudgetWire) (relaypolicy.DeviceMailboxBrokerBudget, error) {
	var result relaypolicy.DeviceMailboxBrokerBudget
	result.StreamID = w.StreamID
	var err error
	for _, field := range []struct {
		wire  string
		value *int64
	}{
		{w.MaxRecords, &result.MaxRecords}, {w.MaxBytes, &result.MaxBytes},
		{w.PayloadOverheadBytes, &result.PayloadOverheadBytes}, {w.MarkerBytes, &result.MarkerBytes},
	} {
		*field.value, err = relayV2Decimal(field.wire)
		if err != nil {
			return result, errRelayServerAuthorityMismatch
		}
	}
	return result, nil
}

func parseRelayV2BudgetPolicy(raw json.RawMessage, digest string,
	scope relaypolicy.FriendCodeScope) (relaypolicy.DeviceMailboxBudgetSplitApproval, error) {
	var result relaypolicy.DeviceMailboxBudgetSplitApproval
	object, err := decodeRelayDenyPolicyObject(raw, "previousV1", "nextV1", "v2", "mailboxBytes",
		"queueMaxReservations", "queueMaxRetainedReservations", "queueMaxReservedBytes",
		"firstContactBytes", "totalStoreBytes", "authorityEvidenceBytes")
	if err != nil {
		return result, errRelayServerAuthorityMismatch
	}
	for _, key := range []string{"previousV1", "nextV1", "v2"} {
		if _, err := decodeRelayDenyPolicyObject(object[key], "streamID", "maxRecords", "maxBytes",
			"payloadOverheadBytes", "markerBytes"); err != nil {
			return result, errRelayServerAuthorityMismatch
		}
	}
	var wire relayV2PolicyWire
	if json.Unmarshal(raw, &wire) != nil {
		return result, errRelayServerAuthorityMismatch
	}
	if result.PreviousV1, err = relayV2BudgetFromWire(wire.PreviousV1); err != nil {
		return result, err
	}
	if result.NextV1, err = relayV2BudgetFromWire(wire.NextV1); err != nil {
		return result, err
	}
	if result.V2, err = relayV2BudgetFromWire(wire.V2); err != nil {
		return result, err
	}
	for _, field := range []struct {
		wire  string
		value *int64
	}{
		{wire.MailboxBytes, &result.MailboxBytes}, {wire.QueueMaxReservations, &result.QueueMaxReservations},
		{wire.QueueMaxRetainedReservations, &result.QueueMaxRetainedReservations},
		{wire.QueueMaxReservedBytes, &result.QueueMaxReservedBytes},
		{wire.FirstContactBytes, &result.FirstContactBytes}, {wire.TotalStoreBytes, &result.TotalStoreBytes},
	} {
		*field.value, err = relayV2Decimal(field.wire)
		if err != nil {
			return result, errRelayServerAuthorityMismatch
		}
	}
	result.AuthorityEvidenceBytes, err = relayV2NonnegativeDecimal(wire.AuthorityEvidenceBytes)
	if err != nil {
		return result, errRelayServerAuthorityMismatch
	}
	result.DecisionDigest = digest
	verified, err := relaypolicy.DeviceMailboxBudgetSplitDigest(scope, result)
	if err != nil || verified != digest {
		return result, errRelayServerAuthorityMismatch
	}
	return result, nil
}
