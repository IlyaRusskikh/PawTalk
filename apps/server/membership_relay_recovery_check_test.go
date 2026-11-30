package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRecoveredRelayMembershipComparesLogicalDataUnderTheRetiredHead(t *testing.T) {
	gate, _, request, staging := testRelaySQLiteCheckpointGate(t)
	ctx := t.Context()
	dockerFixture := os.Getenv("PAWTALK_RECOVERED_MEMBERSHIP_DOCKER_FIXTURE")
	if _, err := gate.authority.db.ExecContext(ctx, `CREATE TABLE recovery_example(value ANY) STRICT;
		INSERT INTO recovery_example VALUES (1), (1.0), ('a'), ('A'), (x'610062'), (NULL), ('a');
		CREATE TABLE IF NOT EXISTS protected_messages(channel_id TEXT, position INTEGER, device_id TEXT,
			profile_id TEXT, operation_id TEXT, key_id TEXT, nonce BLOB, ciphertext BLOB, signature BLOB);
		INSERT INTO protected_messages(channel_id,position,device_id,profile_id,operation_id,key_id,nonce,ciphertext,signature)
		VALUES ('fixture',1,'device','profile','op1','key',zeroblob(12),zeroblob(17),zeroblob(64)),
		       ('fixture',2,'device','profile','op2','key',zeroblob(12),zeroblob(17),zeroblob(64));`); err != nil {
		t.Fatal(err)
	}
	if dockerFixture != "" {
		if _, err := gate.authority.db.ExecContext(ctx, `CREATE TABLE recovery_sorter(payload BLOB NOT NULL) STRICT;
			WITH RECURSIVE rows(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM rows WHERE n<6144)
			INSERT INTO recovery_sorter SELECT zeroblob(4096) FROM rows;`); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint, err := gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	restored := filepath.Join(t.TempDir(), membershipDatabaseFile)
	if _, err := gate.authority.db.ExecContext(ctx, "VACUUM INTO ?", restored); err != nil {
		t.Fatal(err)
	}
	verify := func() error {
		return verifyRecoveredRelayMembership(ctx, restored, archived, gate.authority.scope, request.Head, checkpoint.SHA256)
	}
	update := func(statement string) {
		t.Helper()
		db, err := openExistingMembershipDatabase(restored, url.Values{"mode": {"rw"}})
		if err != nil {
			t.Fatal(err)
		}
		_, execErr := db.ExecContext(ctx, statement)
		if err := errors.Join(execErr, db.Close()); err != nil {
			t.Fatal(err)
		}
	}
	update("ANALYZE; DELETE FROM recovery_example; INSERT INTO recovery_example VALUES ('A'), (1.0), (NULL), ('a'), ('a'), (x'610062'), (1);")
	if err := verify(); err != nil {
		t.Fatalf("equivalent membership with different storage/order was refused: %v", err)
	}
	if dockerFixture != "" {
		writeRecoveredMembershipDockerFile(t, dockerFixture, "checkpoint.sqlite", archived)
		writeRecoveredMembershipDockerFile(t, dockerFixture, "matching.sqlite", restored)
		spec := struct {
			Request relaySQLiteCheckpointRequest `json:"request"`
			Digest  string                       `json:"digest"`
		}{Request: request, Digest: checkpoint.SHA256}
		file, err := os.OpenFile(filepath.Join(dockerFixture, "fixture.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(json.NewEncoder(file).Encode(spec), file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	if err := verifyRecoveredRelayMembership(ctx, restored, archived, gate.authority.scope, request.Head, strings.Repeat("0", 64)); !errors.Is(err, errRelayRecoveredMembershipMismatch) {
		t.Fatalf("incorrect snapshot digest accepted: %v", err)
	}
	if err := os.WriteFile(restored+"-wal", []byte("unresolved journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(); !errors.Is(err, errRelayRecoveredMembershipMismatch) {
		t.Fatalf("unresolved journal accepted: %v", err)
	}
	if err := os.Remove(restored + "-wal"); err != nil {
		t.Fatal(err)
	}
	update("UPDATE protected_messages SET rowid=rowid+20")
	if err := verify(); err != nil {
		t.Fatalf("rowid gaps without a retention order change were refused: %v", err)
	}
	update("UPDATE protected_messages SET rowid=100-rowid")
	if err := verify(); !errors.Is(err, errRelayRecoveredMembershipMismatch) || !strings.Contains(err.Error(), "row order") {
		t.Fatalf("different protected message retention order accepted: %v", err)
	}
	update("UPDATE protected_messages SET rowid=100-rowid")
	update("UPDATE recovery_example SET value=1.0 WHERE typeof(value)='integer'")
	if err := verify(); !errors.Is(err, errRelayRecoveredMembershipMismatch) {
		t.Fatalf("different typed membership contents accepted: %v", err)
	}
	if dockerFixture != "" {
		writeRecoveredMembershipDockerFile(t, dockerFixture, "different.sqlite", restored)
	}
}

func writeRecoveredMembershipDockerFile(t *testing.T, output, name, source string) {
	t.Helper()
	in, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(output, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(out, in)
	if err := errors.Join(copyErr, out.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveredRelayMembershipChecksQualifiedProtectedSchema(t *testing.T) {
	gate, _, request, staging := testRelaySQLiteCheckpointGate(t)
	ctx := t.Context()
	if _, err := gate.authority.db.ExecContext(ctx, "PRAGMA user_version="+strconv.Itoa(protectedStandaloneSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	restored := filepath.Join(t.TempDir(), membershipDatabaseFile)
	if _, err := gate.authority.db.ExecContext(ctx, "VACUUM INTO ?", restored); err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveredRelayMembership(ctx, restored, archived, gate.authority.scope, request.Head, checkpoint.SHA256); err != nil {
		t.Fatalf("equivalent qualified protected copies were refused: %v", err)
	}
}
