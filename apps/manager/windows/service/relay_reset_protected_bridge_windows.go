//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

func verifyWindowsRelayProtectedResetIsolated(raw []byte, scope windowsRelayProtectedResetScope,
	secret [32]byte, workerNonce, restoreOperation, retirementDigest string) error {
	if !scope.valid() || secret == [32]byte{} || !windowsRelayLaunchHex(workerNonce, 64) ||
		!windowsRelayLaunchHex(retirementDigest, 64) ||
		(restoreOperation != "" && !windowsRelayLaunchHex(restoreOperation, 64)) ||
		!windowsRelayResetExactObject(raw, "operation", "mac") {
		return errWindowsRelayProtectedReset
	}
	var receipt struct {
		Operation string `json:"operation"`
		MAC       string `json:"mac"`
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Operation != "isolated" ||
		!windowsRelayLaunchHex(receipt.MAC, 64) {
		return errWindowsRelayProtectedReset
	}
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID, workerNonce,
		scope.RelayID, scope.PreviousGeneration, strconv.FormatUint(scope.Head.Revision, 10),
		scope.Head.Operation, scope.Head.Digest}
	if restoreOperation != "" {
		fields = append(fields, restoreOperation)
	}
	fields = append(fields, "windows-ntfs-retirement", retirementDigest, "relay-deny-policy", "3")
	fields = append(fields, scope.PreviousHead.fields()...)
	fields = append(fields, scope.PolicyDigest)
	want, err := windowsRelayHostFrameMAC(secret, "pawtalk-relay-reset-isolated-v1", fields)
	actual, decodeErr := hex.DecodeString(receipt.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return errWindowsRelayProtectedReset
	}
	return nil
}

func readWindowsRelayProtectedResetLine(input *bufio.Reader) ([]byte, error) {
	if input == nil {
		return nil, errWindowsRelayProtectedReset
	}
	line, err := input.ReadSlice('\n')
	if err != nil || len(line) < 2 || len(line) > windowsRelayResetPeerFrameLimit {
		return nil, errWindowsRelayProtectedReset
	}
	return bytes.Clone(line[:len(line)-1]), nil
}

func writeWindowsRelayProtectedResetLine(output io.Writer, frame []byte) error {
	if output == nil || len(frame) == 0 || len(frame) >= windowsRelayResetPeerFrameLimit {
		return errWindowsRelayProtectedReset
	}
	line := append(bytes.Clone(frame), '\n')
	count, err := output.Write(line)
	if err != nil || count != len(line) {
		return errWindowsRelayProtectedReset
	}
	return nil
}

func readWindowsRelayProtectedResetLineContext(ctx context.Context, input *bufio.Reader) ([]byte, error) {
	return windowsRelayProtectedResetPeerIO(ctx, func() ([]byte, error) {
		return readWindowsRelayProtectedResetLine(input)
	})
}

func writeWindowsRelayProtectedResetLineContext(ctx context.Context, output io.Writer, frame []byte) error {
	_, err := windowsRelayProtectedResetPeerIO(ctx, func() ([]byte, error) {
		return nil, writeWindowsRelayProtectedResetLine(output, frame)
	})
	return err
}

// The service owns the stopped Server process, its kill-on-close Job, the
// inherited NTFS handles and operation.lock. This driver authenticates every
// Server frame and every Host transition. It does not launch or authorize an
// operator; callers cannot use it from an ordinary Relay/Community handler.
func driveWindowsRelayProtectedResetPeerHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, owner *windows.SID, scope windowsRelayProtectedResetScope, secret [32]byte,
	workerNonce, restoreOperation, retirementDigest string, serverIn io.Writer, serverOut io.Reader,
	verifyStopped func() error, verifyConsent func(windowsRelayProtectedResetScope) error,
	verifyRetirement func() error) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		serverIn == nil || serverOut == nil || verifyStopped == nil || verifyConsent == nil || verifyRetirement == nil ||
		secret == [32]byte{} || verifyStopped() != nil || verifyConsent(scope) != nil || verifyRetirement() != nil {
		return errWindowsRelayProtectedReset
	}
	reader := bufio.NewReaderSize(serverOut, windowsRelayResetPeerFrameLimit+1)
	isolated, err := readWindowsRelayProtectedResetLineContext(ctx, reader)
	if err != nil || verifyWindowsRelayProtectedResetIsolated(isolated, scope, secret, workerNonce,
		restoreOperation, retirementDigest) != nil {
		return errWindowsRelayProtectedReset
	}
	if verifyRetirement() != nil || verifyStopped() != nil || verifyConsent(scope) != nil {
		return errWindowsRelayProtectedReset
	}
	if advanceWindowsRelayProtectedResetHeld(ctx, lease, root, owner, scope, relayfloor.AuthorizeReset,
		verifyStopped, verifyConsent, nil) != nil ||
		writeWindowsRelayProtectedResetLineContext(ctx, serverIn, []byte(`{"ready":true}`)) != nil {
		return errWindowsRelayProtectedReset
	}
	pageSource, closePageSource, err := openWindowsRelayProtectedResetPageSourceHeld(lease, scope)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer func() {
		if closePageSource != nil {
			closePageSource()
		}
	}()
	for pages := 0; pages <= 6250; pages++ {
		frame, err := readWindowsRelayProtectedResetLineContext(ctx, reader)
		if err != nil || verifyStopped() != nil || verifyConsent(scope) != nil || verifyRetirement() != nil || ctx.Err() != nil {
			return errWindowsRelayProtectedReset
		}
		fields, err := windowsRelayPlanJSONObject(frame)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		var operation string
		if !windowsRelayPlanString(fields["operation"], &operation) {
			return errWindowsRelayProtectedReset
		}
		if operation == "deny-policy-reset-page" {
			if pages == 6250 {
				return errWindowsRelayProtectedReset
			}
			response, err := serveWindowsRelayProtectedResetPageFromDocumentHeld(ctx, lease, root, scope,
				secret, workerNonce, frame, verifyStopped, verifyConsent, pageSource)
			if err != nil || writeWindowsRelayProtectedResetLineContext(ctx, serverIn, response) != nil {
				return errWindowsRelayProtectedReset
			}
			continue
		}
		if operation != "deny-policy-reset-commit" {
			return errWindowsRelayProtectedReset
		}
		// The exact pages are complete. Release the read pin before the Host
		// atomically replaces the protected policy on COMMIT_RESET.
		closePageSource()
		closePageSource = nil
		permit, err := verifyWindowsRelayProtectedResetCommitRequest(frame, scope, secret, workerNonce, time.Now())
		if err != nil || verifyStopped() != nil || verifyConsent(scope) != nil || verifyRetirement() != nil {
			return errWindowsRelayProtectedReset
		}
		response, err := permit.response(secret, windowsRelayProtectedResetCommitResponseDomain, time.Now())
		if err != nil || writeWindowsRelayProtectedResetLineContext(ctx, serverIn, response) != nil {
			return errWindowsRelayProtectedReset
		}
		seeded, err := readWindowsRelayProtectedResetLineContext(ctx, reader)
		seededPermit, proofErr := permit.verifySeeded(seeded, secret, time.Now())
		if err != nil || proofErr != nil || verifyRetirement() != nil {
			return errWindowsRelayProtectedReset
		}
		verifySeeded := func() error { _, err := permit.verifySeeded(seeded, secret, time.Now()); return err }
		if advanceWindowsRelayProtectedResetHeld(ctx, lease, root, owner, scope, relayfloor.CommitReset,
			verifyStopped, verifyConsent, verifySeeded) != nil {
			return errWindowsRelayProtectedReset
		}
		final, err := seededPermit.finalResponse(secret, time.Now())
		if err != nil || writeWindowsRelayProtectedResetLineContext(ctx, serverIn, final) != nil {
			return errWindowsRelayProtectedReset
		}
		_, err = windowsRelayProtectedResetPeerIO(ctx, func() ([]byte, error) {
			_, err := reader.ReadByte()
			return nil, err
		})
		if err != io.EOF {
			return errWindowsRelayProtectedReset
		}
		return nil
	}
	return errWindowsRelayProtectedReset
}

// The supervisor must close both pipes and kill/wait for the Job on failure.
// A canceled exchange returns promptly; the blocked goroutine then ends when
// those handles close. No canceled pipe may be reused.
func windowsRelayProtectedResetPeerIO(ctx context.Context, work func() ([]byte, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || work == nil {
		return nil, errWindowsRelayProtectedReset
	}
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() { data, err := work(); done <- result{data, err} }()
	select {
	case outcome := <-done:
		if ctx.Err() != nil {
			return nil, errWindowsRelayProtectedReset
		}
		return outcome.data, outcome.err
	case <-ctx.Done():
		return nil, errWindowsRelayProtectedReset
	}
}
