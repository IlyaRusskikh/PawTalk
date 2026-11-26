package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayResetWorkerLimit = 4096

var errRelayResetWorkerProtocol = errors.New("invalid local Relay reset exchange")

type relayResetWorkerInput struct {
	Binding            relayHostBinding       `json:"binding"`
	PreviousRelayID    string                 `json:"previousRelayId"`
	PreviousGeneration string                 `json:"previousGeneration"`
	Head               relayHostAuthorityHead `json:"head"`
	Nonce              string                 `json:"nonce"`
	Key                string                 `json:"key"`
	RestoreOperation   string                 `json:"restoreOperation,omitempty"`
}

type relayResetWorkerFrame struct {
	Operation string          `json:"operation"`
	MAC       string          `json:"mac,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
}

// The trusted host starts this worker only with its reset lifetime lease, an
// offline verified room volume, and private stdin/stdout. It opens no listener.
func runStandaloneRelayResetWorker() error {
	ctx, stop := standaloneShutdownContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayResetWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelayResetWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	wire := relayResetWorkerPipe{input: bufio.NewReaderSize(input, relayResetWorkerLimit+1), output: output}
	config, secret, err := wire.configuration(ctx)
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayServerAuthorityMismatch
	}
	lease, err := acquireRelayPayloadLease(dataDir)
	if err != nil {
		return err
	}
	defer lease.close()
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return errRelayServerAuthorityMismatch
	}
	store := &membershipStore{db: db, now: time.Now}
	authority := startupRelayAuthority(store, config.Binding)
	previous := relaypolicy.FriendCodeScope{RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration}
	planned, err := planRelayGenesis(ctx, authority.scope, config.Head.Operation)
	if err != nil || planned != config.Head {
		return errRelayServerAuthorityMismatch
	}
	var restoredSource *relayResetSource
	if config.RestoreOperation != "" {
		source, checkErr := authority.inspectRestoredResetSource(ctx, config.Head)
		if checkErr != nil {
			return checkErr
		}
		restoredSource = &source
		if source.committed {
			err = lease.verifyRetiredRestoredPayload(authority.scope, config.Head.Operation)
		} else {
			err = lease.retireRestoredPayload(authority.scope, config.Head.Operation)
		}
	} else {
		applied, checkErr := authority.hasResetTarget(ctx, previous, config.Head)
		if checkErr != nil {
			return checkErr
		}
		if applied {
			err = lease.verifyRetiredGeneration(previous, authority.scope)
		} else {
			err = lease.retireGeneration(previous, authority.scope)
		}
	}
	if err != nil {
		return err
	}
	if err := wire.receipt(ctx, config, secret, "isolated"); err != nil {
		return err
	}
	ready, err := wire.read(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(ready, []byte(`{"ready":true}`)) {
		return errRelayResetWorkerProtocol
	}
	exchange := func(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
		return wire.exchange(ctx, "reset", request)
	}
	observe := func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		return wire.exchange(ctx, "observe", request)
	}
	if restoredSource == nil {
		err = coordinateRelayGenerationReset(ctx, store, config.Binding, previous, config.Head, secret, time.Now, exchange, observe)
	} else {
		err = coordinateRelayRestoredGenerationReset(ctx, store, config.Binding, previous, config.Head, *restoredSource, secret, time.Now, exchange, observe)
	}
	if err != nil {
		return err
	}
	return wire.receipt(ctx, config, secret, "complete")
}

type relayResetWorkerPipe struct {
	input  *bufio.Reader
	output io.Writer
}

func (wire *relayResetWorkerPipe) configuration(ctx context.Context) (relayResetWorkerInput, [32]byte, error) {
	var config relayResetWorkerInput
	var noKey [32]byte
	data, err := wire.read(ctx)
	if err != nil {
		return config, noKey, err
	}
	if json.Unmarshal(data, &config) != nil {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	encoded, err := json.Marshal(config)
	if err != nil || !bytes.Equal(data, encoded) || !validHexID(config.Nonce, 64) || !validHexID(config.Key, 64) ||
		(config.RestoreOperation != "" && !validHexID(config.RestoreOperation, 64)) ||
		!validRelayResetScope(config.Binding, relaypolicy.FriendCodeScope{
			RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration,
		}, config.Head) {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	key, err := hex.DecodeString(config.Key)
	if err != nil || [32]byte(key) == noKey {
		return relayResetWorkerInput{}, noKey, errRelayResetWorkerProtocol
	}
	config.Key = ""
	return config, [32]byte(key), nil
}

func (wire *relayResetWorkerPipe) receipt(ctx context.Context, config relayResetWorkerInput, secret [32]byte, operation string) error {
	binding := config.Binding
	fields := []string{
		"pawtalk-relay-reset-" + operation + "-v1",
		binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID, config.Nonce,
		config.PreviousRelayID, config.PreviousGeneration, strconv.FormatInt(config.Head.Revision, 10),
		config.Head.Operation, config.Head.Digest,
	}
	if config.RestoreOperation != "" {
		fields = append(fields, config.RestoreOperation)
	}
	mac, err := relayHostMAC(secret, fields...)
	if err != nil {
		return err
	}
	return wire.write(ctx, relayResetWorkerFrame{Operation: operation, MAC: hex.EncodeToString(mac)})
}

func (wire *relayResetWorkerPipe) exchange(ctx context.Context, operation string, request any) (relayHostObservationResponse, error) {
	encoded, err := json.Marshal(request)
	if err != nil {
		return relayHostObservationResponse{}, err
	}
	if err := wire.write(ctx, relayResetWorkerFrame{Operation: operation, Request: encoded}); err != nil {
		return relayHostObservationResponse{}, err
	}
	reply, err := wire.read(ctx)
	if err != nil {
		return relayHostObservationResponse{}, err
	}
	if bytes.Equal(reply, []byte(`{"denied":true}`)) {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	return decodeRelayHostUnixReply(reply)
}

func (wire *relayResetWorkerPipe) read(ctx context.Context) ([]byte, error) {
	return relayResetPipeIO(ctx, func() ([]byte, error) {
		line, err := wire.input.ReadSlice('\n')
		if err != nil || len(line) < 2 || len(line) > relayResetWorkerLimit {
			return nil, errRelayResetWorkerProtocol
		}
		return bytes.Clone(line[:len(line)-1]), nil
	})
}

func (wire *relayResetWorkerPipe) write(ctx context.Context, frame relayResetWorkerFrame) error {
	line, err := json.Marshal(frame)
	if err != nil || len(line) >= relayResetWorkerLimit {
		return errRelayResetWorkerProtocol
	}
	line = append(line, '\n')
	_, err = relayResetPipeIO(ctx, func() ([]byte, error) {
		count, err := wire.output.Write(line)
		if err == nil && count != len(line) {
			err = io.ErrShortWrite
		}
		return nil, err
	})
	return err
}

// Only one line operation may be outstanding at a time. After cancellation
// the worker exits; it never reuses the pipe or waits on the blocked peer.
func relayResetPipeIO(ctx context.Context, work func() ([]byte, error)) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done := make(chan result, 1)
	go func() {
		data, err := work()
		done <- result{data: data, err: err}
	}()
	select {
	case output := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return output.data, output.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
