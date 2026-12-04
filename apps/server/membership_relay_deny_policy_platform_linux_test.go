package main

import (
	"context"
	"io"
	"testing"
)

func runPlatformDenyPolicyResetWorker(_ *testing.T, ctx context.Context, _, room, _ string, input io.Reader, output io.Writer) error {
	return runRelayResetWorker(ctx, room, input, output)
}
