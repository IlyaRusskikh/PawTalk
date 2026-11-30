//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestProtectedRelayOperatorObservationsRequireIndependentScopes(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	var observations atomic.Int64
	observe := gate.observe
	gate.observe = func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		observations.Add(1)
		return observe(ctx, request)
	}
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 10, ReservedMembers: 2})
	gate.operatorAccess = &admission
	gate.operations = newRelayOperations(fixture.clock)
	mailbox := relayDeviceMailbox{gate: gate, admissionCapacity: &admission.Capacity}
	bearer := fixture.member.Token
	router := protectedStandaloneHTTPHandler(fixture.runtime, config{}, nil, &relayMailboxHTTPHandler{mailbox: mailbox})
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	request := func(path string, status int, target any) http.Header {
		t.Helper()
		get, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		get.Header.Set("Authorization", "Bearer "+bearer)
		response, err := server.Client().Do(get)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != status {
			t.Fatalf("%s status %d, want %d", path, response.StatusCode, status)
		}
		if target != nil {
			if err := json.NewDecoder(response.Body).Decode(target); err != nil {
				t.Fatal(err)
			}
		}
		return response.Header
	}
	before := observations.Load()
	request(relayOperatorHealthPath, http.StatusForbidden, nil)
	if observations.Load() != before {
		t.Fatal("unassigned Community actor made a Host observation")
	}

	assignedAt := fixture.clock
	assign := func(operation string, expected int64, scopes relaypolicy.RelayOperatorScopes) relayHostAuthorityHead {
		t.Helper()
		head, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
				return err
			}
			binding, err := fixture.runtime.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
			if err != nil {
				return err
			}
			if _, _, err := relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, expected, scopes); err != nil {
				return err
			}
			if expected != 0 {
				return nil
			}
			return relaypolicy.IssueGrant(ctx, tx, assignedAt, admission, relaypolicy.GrantRequest{
				ID: "fixture-grant", ProfileID: strings.Repeat("c", 64),
				Source: relaypolicy.OperatorGrant, ExpiresAt: assignedAt.Add(time.Hour),
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		return head
	}

	head := assign("2", 0, relaypolicy.RelayOperatorView)
	gate.resourcePressure = &relayPressureState{}
	disk := relayRuntimeDiskObservation{ObservedAtMS: fixture.clock.UnixMilli(),
		ExpiresAtMS: fixture.clock.Add(time.Second).UnixMilli(), FreeBytes: 15, Minimum: 20, Recovery: 40}
	gate.resourcePressure.disk.Store(&disk)
	header := request(relayOperatorAccessPath, http.StatusOK, nil)
	if header.Get("PawTalk-Relay-Operator-Observations") != "health,audit" {
		t.Fatalf("observations capability missing: %+v", header)
	}
	var view relayOperatorHealthReply
	request(relayOperatorHealthPath, http.StatusOK, &view)
	profiles, external := view.Health.Metrics["profiles"], view.Health.Metrics["externalProfiles"]
	if view.Head != head || profiles.Value != 1 || profiles.Limit == nil || *profiles.Limit != 10 ||
		external.Value != 1 || external.Limit == nil || *external.Limit != 8 {
		t.Fatalf("viewer health = %+v", view)
	}
	if _, exists := view.Health.Metrics["queueBytes"]; exists || view.BrokerObservation != "unknown" {
		t.Fatal("omitted broker yielded a synthetic observation")
	}
	publicHealth, err := json.Marshal(view)
	if err != nil || view.DiskPressure != "low" || view.Health.Pressure != "constrained" || view.Health.Disk != nil ||
		strings.Contains(string(publicHealth), "freeBytes") || strings.Contains(string(publicHealth), "minimum") {
		t.Fatalf("public disk and resource projection = %s (%v)", publicHealth, err)
	}
	if err := collectRelayRuntimeStatus(ctx, mailbox, nil, func(_ context.Context, _ verifiedRelayHostObservation, status relayRuntimeStatus) error {
		if status.Disk == nil || *status.Disk != disk {
			t.Fatalf("local Manager disk projection = %+v", status.Disk)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before = observations.Load()
	request(relayOperatorAuditPath, http.StatusForbidden, nil)
	if observations.Load() != before {
		t.Fatal("view-only operator made a Host audit observation")
	}

	head = assign("3", 1, relaypolicy.RelayOperatorView|relaypolicy.RelayOperatorAuditView)
	gate.recordOperation(relayOperationGrantIssued, 1)
	gate.recordOperationError(fmt.Errorf("synthetic-private-argument: %w", relaypolicy.ErrProfileLimit), false)
	var result relayOperatorAuditReply
	request(relayOperatorAuditPath, http.StatusOK, &result)
	if result.Head != head || len(result.Windows) == 0 || len(result.Windows) > 2 {
		t.Fatalf("Relay audit = %+v", result)
	}
	current := result.Windows[len(result.Windows)-1]
	payload, err := json.Marshal(result)
	if err != nil || !current.Partial || current.Counts["grantIssued"] != 1 || current.Counts["quotaDenied"] != 1 ||
		strings.Contains(string(payload), "synthetic-private-argument") || strings.Contains(string(payload), "fixture-grant") {
		t.Fatalf("Relay audit did not preserve the bounded aggregate projection: %s (%v)", payload, err)
	}
	assign("4", 2, relaypolicy.RelayOperatorView)
	if _, err := collectRelayOperatorAudit(ctx, gate, bearer); !errors.Is(err, errRelayOperatorDenied) {
		t.Fatalf("revoked audit scope still visible: %v", err)
	}
}
