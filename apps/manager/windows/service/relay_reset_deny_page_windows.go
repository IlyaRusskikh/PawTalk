//go:build windows

package main

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"pawtalk/manager-host/relayfloor"
)

const windowsRelayProtectedResetPageRequestDomain = "pawtalk-relay-host-deny-policy-reset-page-request-v1"
const windowsRelayProtectedResetPageResponseDomain = "pawtalk-relay-host-deny-policy-reset-page-response-v1"

type windowsRelayProtectedResetPageRequest struct {
	windowsRelayWorkerBinding
	Nonce              string                         `json:"nonce"`
	Version            int                            `json:"version"`
	IssuedAtMS         int64                          `json:"issuedAtMs"`
	ExpiresAtMS        int64                          `json:"expiresAtMs"`
	MAC                string                         `json:"mac"`
	PreviousGeneration string                         `json:"previousGeneration"`
	PreviousHead       windowsRelayDenyTransitionHead `json:"previousHead"`
	Head               windowsRelayDenyTransitionHead `json:"head"`
	WorkerNonce        string                         `json:"workerNonce"`
	PolicyDigest       string                         `json:"policyDigest"`
	AfterProfileID     *string                        `json:"afterProfileId"`
}

func (document *windowsRelayDenyPolicyDocument) generationResetPage(after *string) ([]any, *string, error) {
	if document == nil || document.state["pending"] == nil {
		return nil, nil, errWindowsRelayProtectedReset
	}
	start := 0
	if after != nil {
		index := sort.Search(len(document.rows), func(i int) bool {
			return document.rows[i].([]any)[0].(string) >= *after
		})
		found := index < len(document.rows) && document.rows[index].([]any)[0] == *after
		start = index + 1
		if !found || start%16 != 0 || start >= len(document.rows) {
			return nil, nil, errWindowsRelayProtectedReset
		}
	}
	end := min(start+16, len(document.rows))
	page := document.rows[start:end]
	if page == nil {
		page = []any{}
	}
	var next *string
	if end < len(document.rows) {
		value := document.rows[end-1].([]any)[0].(string)
		next = &value
	}
	return page, next, nil
}

// Pin the authenticated policy bytes once across the page exchange. This
// read-only handle denies write and delete sharing, so a later page cannot
// observe different rows while the reset worker assembles the signed set.
func openWindowsRelayProtectedResetPageSourceHeld(lease *windowsRelayHostOperationLease,
	scope windowsRelayProtectedResetScope) (*windowsRelayDenyPolicyDocument, func(), error) {
	if lease == nil || lease.file == 0 || !scope.valid() {
		return nil, nil, errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-deny-policy-v1.json")
	file, parents, err := pinWindowsRelayPlanFileWithControlShare(path, windowsRelayFloorControlSecurity, true)
	if err != nil {
		return nil, nil, errWindowsRelayProtectedReset
	}
	document, err := readWindowsRelayDenyPolicyDocument(lease, scope.Project, scope.RelayID, scope.PreviousGeneration)
	if err != nil {
		file.Close()
		parents.close()
		return nil, nil, errWindowsRelayProtectedReset
	}
	changed, err := document.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
		scope.PreviousHead, scope.Head, scope.PolicyDigest)
	if err != nil || changed {
		clear(document.key[:])
		file.Close()
		parents.close()
		return nil, nil, errWindowsRelayProtectedReset
	}
	close := func() {
		clear(document.key[:])
		_ = file.Close()
		parents.close()
	}
	return &document, close, nil
}

func verifyWindowsRelayProtectedResetPageRequest(raw []byte, scope windowsRelayProtectedResetScope,
	secret [32]byte, workerNonce string, now time.Time) (windowsRelayProtectedResetPageRequest, []string, error) {
	var denied windowsRelayProtectedResetPageRequest
	if !scope.valid() || secret == [32]byte{} || !windowsRelayLaunchHex(workerNonce, 64) ||
		len(raw) == 0 || len(raw) >= windowsRelayResetPeerFrameLimit || rejectDuplicateJSON(raw) != nil {
		return denied, nil, errWindowsRelayProtectedReset
	}
	envelope, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"deny-policy-reset-page"` {
		return denied, nil, errWindowsRelayProtectedReset
	}
	object, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(object) != 15 {
		return denied, nil, errWindowsRelayProtectedReset
	}
	for _, key := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "version",
		"issuedAtMs", "expiresAtMs", "mac", "previousGeneration", "previousHead", "head",
		"workerNonce", "policyDigest", "afterProfileId"} {
		if object[key] == nil {
			return denied, nil, errWindowsRelayProtectedReset
		}
	}
	if !windowsRelayResetExactObject(object["previousHead"], "revision", "operation", "digest") ||
		!windowsRelayResetExactObject(object["head"], "revision", "operation", "digest") ||
		json.Unmarshal(envelope["request"], &denied) != nil {
		return windowsRelayProtectedResetPageRequest{}, nil, errWindowsRelayProtectedReset
	}
	if denied.windowsRelayWorkerBinding != (windowsRelayWorkerBinding{scope.Project, scope.RelayID,
		scope.Generation, scope.RuntimeID}) || denied.Version != 1 ||
		!windowsRelayLaunchHex(denied.Nonce, 64) || !windowsRelayLaunchHex(denied.MAC, 64) ||
		denied.PreviousGeneration != scope.PreviousGeneration || denied.PreviousHead != scope.PreviousHead ||
		denied.Head != scope.Head || denied.WorkerNonce != workerNonce || denied.PolicyDigest != scope.PolicyDigest ||
		denied.IssuedAtMS <= 0 || denied.ExpiresAtMS <= denied.IssuedAtMS ||
		denied.ExpiresAtMS-denied.IssuedAtMS > 5000 || now.UnixMilli() < denied.IssuedAtMS ||
		now.UnixMilli() >= denied.ExpiresAtMS ||
		(denied.AfterProfileID != nil && !windowsRelayLaunchHex(*denied.AfterProfileID, 64)) {
		return windowsRelayProtectedResetPageRequest{}, nil, errWindowsRelayProtectedReset
	}
	after := ""
	if denied.AfterProfileID != nil {
		after = *denied.AfterProfileID
	}
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID,
		denied.Nonce, "1", strconv.FormatInt(denied.IssuedAtMS, 10), strconv.FormatInt(denied.ExpiresAtMS, 10),
		scope.PolicyDigest, scope.PreviousGeneration}
	fields = append(fields, scope.PreviousHead.fields()...)
	fields = append(fields, scope.Head.fields()...)
	fields = append(fields, workerNonce, after)
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetPageRequestDomain, fields)
	actual, decodeErr := hex.DecodeString(denied.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return windowsRelayProtectedResetPageRequest{}, nil, errWindowsRelayProtectedReset
	}
	return denied, fields, nil
}

// Serve one page only after a fresh native F and protected-document check.
// A caller must re-enter for each request and keep the stopped Server fence.
func serveWindowsRelayProtectedResetPageHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, scope windowsRelayProtectedResetScope, secret [32]byte, workerNonce string,
	raw []byte, verifyStopped func() error, verifyConsent func(windowsRelayProtectedResetScope) error) ([]byte, error) {
	return serveWindowsRelayProtectedResetPageFromDocumentHeld(ctx, lease, root, scope, secret, workerNonce,
		raw, verifyStopped, verifyConsent, nil)
}

func serveWindowsRelayProtectedResetPageFromDocumentHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, scope windowsRelayProtectedResetScope, secret [32]byte, workerNonce string,
	raw []byte, verifyStopped func() error, verifyConsent func(windowsRelayProtectedResetScope) error,
	pinned *windowsRelayDenyPolicyDocument) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || verifyStopped == nil ||
		verifyConsent == nil || verifyStopped() != nil || verifyConsent(scope) != nil {
		return nil, errWindowsRelayProtectedReset
	}
	request, fields, err := verifyWindowsRelayProtectedResetPageRequest(raw, scope, secret, workerNonce, time.Now())
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return nil, errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || !scope.matchesFloor(&floor, relayfloor.CommitReset) ||
		floor.Authority.Reset == nil || floor.Authority.Reset.Phase != "issued" {
		return nil, errWindowsRelayProtectedReset
	}
	document := pinned
	if document == nil {
		fresh, err := readWindowsRelayDenyPolicyDocument(lease, scope.Project, scope.RelayID, scope.PreviousGeneration)
		if err != nil {
			return nil, errWindowsRelayProtectedReset
		}
		defer clear(fresh.key[:])
		if changed, err := fresh.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
			scope.PreviousHead, scope.Head, scope.PolicyDigest); err != nil || changed {
			return nil, errWindowsRelayProtectedReset
		}
		document = &fresh
	}
	if document.state["pending"] == nil {
		return nil, errWindowsRelayProtectedReset
	}
	page, next, err := document.generationResetPage(request.AfterProfileID)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	canonical, err := json.Marshal(page)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	after := ""
	if next != nil {
		after = *next
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetPageResponseDomain,
		append(fields, after, string(canonical)))
	if err != nil || verifyStopped() != nil || verifyConsent(scope) != nil || ctx.Err() != nil ||
		time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayProtectedReset
	}
	response, err := json.Marshal(struct {
		Version            int     `json:"version"`
		Rows               []any   `json:"rows"`
		NextAfterProfileID *string `json:"nextAfterProfileId"`
		MAC                string  `json:"mac"`
	}{1, page, next, hex.EncodeToString(mac)})
	if err != nil || len(response) >= windowsRelayResetPeerFrameLimit {
		return nil, errWindowsRelayProtectedReset
	}
	return response, nil
}
