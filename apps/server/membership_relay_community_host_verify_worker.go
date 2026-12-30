package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

var errCommunityDisclosureVerifyWorker = errors.New("Community disclosure snapshot unavailable")

type communityDisclosureVerifyRequest struct {
	Scope relayCommunityAuthorityScope `json:"scope"`
	Head  relayCommunityAuthorityHead  `json:"head"`
	Nonce string                       `json:"nonce"`
}

type communityDisclosureVerifyReceipt struct {
	Schema int                         `json:"schema"`
	Nonce  string                      `json:"nonce"`
	Head   relayCommunityAuthorityHead `json:"head"`
}

func verifyCommunityDisclosureScopeSnapshot(ctx context.Context, tx *sql.Tx,
	scope relayCommunityAuthorityScope) error {
	var serverID string
	var schema int
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schema) != nil || serverID != scope.ServerID {
		return errCommunityDisclosureVerifyWorker
	}
	store := &membershipStore{}
	if schema == protectedStandaloneSchemaVersion {
		if tx.QueryRowContext(ctx, `SELECT json_extract(receipt,'$.binding')
			FROM main.protected_standalone_bootstrap WHERE id=1`).Scan(&store.protectedBinding) != nil ||
			!validHexID(store.protectedBinding, 64) {
			return errCommunityDisclosureVerifyWorker
		}
	}
	cutover, err := store.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil || cutover != scope.CutoverDigest {
		return errCommunityDisclosureVerifyWorker
	}
	var present bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_server_authority
		WHERE id=1 AND relay_id=? AND generation_id=?)`, scope.RelayID, scope.GenerationID).Scan(&present) != nil || !present {
		return errCommunityDisclosureVerifyWorker
	}
	return nil
}

// Host invokes this helper only from the verified installed Server image, on
// the exact selected room volume. It independently opens a read-only SQLite
// snapshot; a Server-supplied cached head is never accepted as freshness.
// The caller still has to pin the live Server process and coordinate its writer
// fence. This helper alone never enables common-Community disclosure.
func verifyCommunityDisclosureSnapshot(ctx context.Context, path string, raw []byte) (communityDisclosureVerifyReceipt, error) {
	return verifyCommunityDisclosureSnapshotVersion(ctx, path, raw, false)
}

// The legacy verifier is callable only by an independently armed Host
// migration. It proves the predecessor projection before the consent table is
// added; the ordinary verifier never accepts that old schema.
func verifyCommunityDisclosureLegacySnapshot(ctx context.Context, path string, raw []byte) (communityDisclosureVerifyReceipt, error) {
	return verifyCommunityDisclosureSnapshotVersion(ctx, path, raw, true)
}

func verifyCommunityDisclosureSnapshotVersion(ctx context.Context, path string, raw []byte,
	legacy bool) (communityDisclosureVerifyReceipt, error) {
	var denied communityDisclosureVerifyReceipt
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > 2048 {
		return denied, errCommunityDisclosureVerifyWorker
	}
	object, err := decodeRelayDenyPolicyObject(raw, "scope", "head", "nonce")
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	if _, err = decodeRelayDenyPolicyObject(object["head"], "sequence", "operationId", "authorityDigest"); err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	var request communityDisclosureVerifyRequest
	if json.Unmarshal(raw, &request) != nil || !request.Scope.valid() || !request.Head.valid() ||
		!validHexID(request.Nonce, 64) || path == "" {
		return denied, errCommunityDisclosureVerifyWorker
	}
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	defer tx.Rollback()
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, request.Scope) != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	observed, err := readCommunityDisclosureHead(ctx, tx, request.Scope, !legacy)
	if legacy && err == nil {
		var present int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master WHERE type='table'
			AND name='community_disclosure_consents'`).Scan(&present) != nil || present != 0 ||
			!communityDisclosureTriggersPresentBeforeConsent(ctx, tx) {
			err = errCommunityDisclosureVerifyWorker
		} else {
			var serial, marker int64
			serial, marker, err = readCommunityDisclosureSerials(ctx, tx)
			if err == nil && serial == marker {
				var digest string
				digest, err = communityDisclosureAuthorityDigestBeforeConsent(ctx, tx)
				if err == nil && digest != observed.AuthorityDigest {
					err = errCommunityDisclosureVerifyWorker
				}
			} else {
				err = errCommunityDisclosureVerifyWorker
			}
		}
	}
	if err != nil || observed != request.Head || tx.Commit() != nil || ctx.Err() != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	schema := 1
	if legacy {
		schema = 2
	}
	return communityDisclosureVerifyReceipt{Schema: schema, Nonce: request.Nonce, Head: observed}, nil
}

func runCommunityDisclosureVerifyWorker() error {
	return runCommunityDisclosureVerifyWorkerVersion(false)
}

func runCommunityDisclosureLegacyVerifyWorker() error {
	return runCommunityDisclosureVerifyWorkerVersion(true)
}

func runCommunityDisclosureVerifyWorkerVersion(legacy bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2049))
	if err != nil || len(raw) > 2048 {
		return errCommunityDisclosureVerifyWorker
	}
	path := filepath.Join(stateDir(), membershipDatabaseFile)
	receipt, err := verifyCommunityDisclosureSnapshotVersion(ctx, path, bytes.TrimSpace(raw), legacy)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}

type communityDisclosureVirginRequest struct {
	Scope relayCommunityAuthorityScope `json:"scope"`
	Nonce string                       `json:"nonce"`
}

type communityDisclosureVirginReceipt struct {
	Schema int                          `json:"schema"`
	Nonce  string                       `json:"nonce"`
	Scope  relayCommunityAuthorityScope `json:"scope"`
}

// First activation is a separate read-only mode: the Host checks the exact
// selected installed scope before it durably arms a one-use genesis intent.
// A pre-existing head is never silently adopted as fresh Host authority.
func verifyCommunityDisclosureVirginSnapshot(ctx context.Context, path string,
	raw []byte) (communityDisclosureVirginReceipt, error) {
	var denied communityDisclosureVirginReceipt
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > 1024 || path == "" {
		return denied, errCommunityDisclosureVerifyWorker
	}
	object, err := decodeRelayDenyPolicyObject(raw, "scope", "nonce")
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	var request communityDisclosureVirginRequest
	if json.Unmarshal(raw, &request) != nil || !request.Scope.valid() || !validHexID(request.Nonce, 64) {
		return denied, errCommunityDisclosureVerifyWorker
	}
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	defer tx.Rollback()
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, request.Scope) != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	var existing int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master
		WHERE type='table' AND name IN ('community_disclosure_authority','community_disclosure_mutation_marker')`).Scan(&existing) != nil ||
		existing != 0 || tx.Commit() != nil || ctx.Err() != nil {
		return denied, errCommunityDisclosureVerifyWorker
	}
	return communityDisclosureVirginReceipt{Schema: 1, Nonce: request.Nonce, Scope: request.Scope}, nil
}

func runCommunityDisclosureVirginWorker() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	if err != nil || len(raw) > 1024 {
		return errCommunityDisclosureVerifyWorker
	}
	path := filepath.Join(stateDir(), membershipDatabaseFile)
	receipt, err := verifyCommunityDisclosureVirginSnapshot(ctx, path, bytes.TrimSpace(raw))
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
