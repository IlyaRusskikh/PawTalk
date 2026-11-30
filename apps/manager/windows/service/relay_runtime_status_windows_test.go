package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayOperationsObservationAuthenticatesExactOfferWithoutFallback(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	security, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	const payload = `{"version":1,"observedAtMs":60001,"coverageStartedAtMs":60001,"earlierWindowsUnavailable":false,"windows":[{"startMs":60000,"partial":true,"counts":{"started":1}}],"metrics":{}}`
	stateBinding := strings.Repeat("d", 64)
	secret := sha256.Sum256([]byte("disposable operations fixture"))

	for _, mode := range []string{"valid", "unsupported", "ordinary-status-domain", "different-runtime", "wrong-nonce"} {
		t.Run(mode, func(t *testing.T) {
			host, err := bindWindowsRelayHostPipe(windows.CurrentProcess(), security)
			if err != nil {
				t.Fatal(err)
			}
			defer host.close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := make(chan []byte, 1)
			go func() {
				result <- observeWindowsRelayChildRuntime(ctx, host, binding, stateBinding, secret, windowsRelayOperationsObservation, "")
			}()
			pipe := openOperationsFixturePipe(t, ctx, host)
			defer func() {
				if pipe != 0 {
					_ = windows.CloseHandle(pipe)
				}
			}()
			client := windowsRelayHostPipe{pipe: pipe, process: host.process}
			var offer [34]byte
			count, err := client.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
				return windows.ReadFile(pipe, offer[:], count, io)
			})
			if count != 33 || err != nil || offer[0] != 3 || [32]byte(offer[1:33]) == ([32]byte{}) {
				t.Fatalf("unexpected operations offer length=%d marker=%d error=%v", count, offer[0], err)
			}
			if mode == "unsupported" {
				_ = windows.CloseHandle(pipe)
				pipe = 0
				if got := <-result; got != nil || ctx.Err() != nil {
					t.Fatal("an unsupported operations offer must return before its deadline without fallback")
				}
				return
			}

			domain, runtime := "pawtalk-relay-operations-reply-v1", binding.RuntimeID
			switch mode {
			case "ordinary-status-domain":
				domain = "pawtalk-relay-runtime-status-reply-v1"
			case "different-runtime":
				runtime = strings.Repeat("f", 32)
			case "wrong-nonce":
				offer[1] ^= 1
			}
			operation := sha256.Sum256([]byte("operation"))
			digest := sha256.Sum256([]byte("head"))
			bodyHash := sha256.Sum256([]byte(payload))
			mac := hmac.New(sha256.New, secret[:])
			for _, field := range []string{domain, binding.Project, binding.RelayID, binding.Generation, runtime,
				"2", hex.EncodeToString(operation[:]), hex.EncodeToString(digest[:]),
				hex.EncodeToString(offer[:33]), hex.EncodeToString(bodyHash[:])} {
				mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(field))))
				mac.Write([]byte(field))
			}
			reply := binary.BigEndian.AppendUint64(nil, 2)
			reply = append(reply, operation[:]...)
			reply = append(reply, digest[:]...)
			reply = append(reply, mac.Sum(nil)...)
			reply = append(reply, payload...)
			count, err = client.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
				return windows.WriteFile(pipe, reply, count, io)
			})
			if int(count) != len(reply) || err != nil {
				t.Fatalf("write fixture response: %v", err)
			}
			observation := <-result
			if mode != "valid" {
				if observation != nil || ctx.Err() != nil {
					t.Fatal("rejected attestation returned results or attempted fallback")
				}
				return
			}
			var got struct {
				Binding      windowsRelayWorkerBinding
				StateBinding string
				Head         struct {
					Revision          uint64
					Operation, Digest string
				}
				Sample json.RawMessage
			}
			if json.Unmarshal(observation, &got) != nil || got.Binding != binding || got.StateBinding != stateBinding ||
				got.Head.Revision != 2 || got.Head.Operation != hex.EncodeToString(operation[:]) ||
				got.Head.Digest != hex.EncodeToString(digest[:]) || string(got.Sample) != payload {
				t.Fatalf("operations projection did not preserve the exact scope and sample: %+v", got)
			}
		})
	}
}

func openOperationsFixturePipe(t *testing.T, ctx context.Context, host *windowsRelayHostPipe) windows.Handle {
	t.Helper()
	for ctx.Err() == nil {
		pipe, err := openWindowsRelayRecoveryClient(ctx, host.name+".status", host.process)
		if err == nil {
			return pipe
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			t.Fatalf("open operations fixture pipe: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal(ctx.Err())
	return 0
}
