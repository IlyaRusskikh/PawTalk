//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const (
	windowsRelayCutoverStopping uint32 = iota + 1
	windowsRelayCutoverStopUnverified
	windowsRelayCutoverOldStopped
	windowsRelayCutoverRestartUnverified
	windowsRelayCutoverCommunityRunning
)

func windowsRelayCapacityPrepareReason(stage uint32) string {
	if stage == 50 {
		return "OPERATOR_WITNESS_PAIR_UNVERIFIED"
	}
	stages := [...]string{"", "OPERATOR_PLAN_UNVERIFIED", "OPERATOR_BRIDGE_UNVERIFIED",
		"OPERATOR_OBSERVATION_UNVERIFIED", "OPERATOR_OPERATION_ID_UNAVAILABLE",
		"OPERATOR_HOST_LOCK_UNAVAILABLE", "OPERATOR_INTENT_UNVERIFIED",
		"OPERATOR_LIVE_UNVERIFIED", "OPERATOR_FLOOR_UNVERIFIED",
		"OPERATOR_PERSIST_UNVERIFIED", "OPERATOR_PLAN_INSPECTION_UNVERIFIED",
		"OPERATOR_PLAN_CHANGED", "OPERATOR_SESSION_CHANGED",
		"OPERATOR_AUTHORITY_PLAN_CHANGED", "OPERATOR_GENESIS_PLAN_CHANGED",
		"OPERATOR_INSTALLED_RECORD_UNVERIFIED", "OPERATOR_FLOOR_RECORD_UNVERIFIED",
		"OPERATOR_PROVISION_MARKER_UNVERIFIED", "OPERATOR_INSTALLED_CONTENT_UNVERIFIED",
		"OPERATOR_FLOOR_CONTENT_UNVERIFIED", "OPERATOR_FLOOR_PROTOCOL_UNVERIFIED",
		"OPERATOR_FLOOR_IDENTITY_UNVERIFIED", "OPERATOR_FLOOR_HEAD_UNVERIFIED",
		"OPERATOR_PROVISION_CONTENT_UNVERIFIED", "OPERATOR_DENY_POLICY_UNVERIFIED",
		"OPERATOR_FIRST_LIVE_VERIFIED", "OPERATOR_INTENT_FILE_WRITTEN",
		"OPERATOR_INTENT_DIRECTORY_FLUSHED", "OPERATOR_INTENT_RECORD_READ",
		"OPERATOR_SECOND_LIVE_VERIFIED", "OPERATOR_FINAL_FLUSH_VERIFIED",
		"OPERATOR_NATIVE_LOCK_UNVERIFIED", "OPERATOR_NATIVE_PATH_UNVERIFIED",
		"OPERATOR_NATIVE_PARENT_UNVERIFIED", "OPERATOR_NATIVE_CONTROL_OPEN_UNVERIFIED",
		"OPERATOR_NATIVE_CONTROL_SECURITY_UNVERIFIED", "OPERATOR_NATIVE_LOCK_OPEN_UNVERIFIED",
		"OPERATOR_NATIVE_LOCK_SECURITY_UNVERIFIED", "OPERATOR_NATIVE_FLUSH_UNVERIFIED",
		"OPERATOR_NATIVE_LOCK_READY"}
	if stage > 0 && stage < uint32(len(stages)) {
		return stages[stage]
	}
	return ""
}

func windowsRelayCapacityContinueReason(stage uint32) string {
	stages := [...]string{"", "CONTINUE_REQUEST_UNVERIFIED", "CONTINUE_NATIVE_PIN_UNAVAILABLE",
		"CONTINUE_NATIVE_PLAN_UNVERIFIED", "CONTINUE_OPERATOR_UNVERIFIED",
		"CONTINUE_INTENT_UNVERIFIED", "CONTINUE_FRESH_OBSERVATION_UNVERIFIED",
		"CONTINUE_SESSION_UNAVAILABLE", "CONTINUE_HOST_LOCK_UNAVAILABLE",
		"CONTINUE_HOST_REBOUND_UNVERIFIED", "CONTINUE_HOST_IDENTITY_UNVERIFIED",
		"CONTINUE_SCHEMA_JOURNAL_UNVERIFIED", "CONTINUE_SCHEMA_PHASE_UNVERIFIED"}
	if stage > 0 && stage < uint32(len(stages)) {
		return stages[stage]
	}
	return ""
}

func windowsRelayCapacitySelectReason(stage uint32) string {
	stages := [...]string{"", "SELECT_REQUEST_UNVERIFIED", "SELECT_PLAN_UNVERIFIED",
		"SELECT_NATIVE_SESSION_UNAVAILABLE", "SELECT_INSTALLED_PLAN_UNVERIFIED",
		"SELECT_FRESH_OBSERVATION_UNVERIFIED", "SELECT_HOST_OWNER_UNAVAILABLE",
		"SELECT_HOST_LOCK_UNAVAILABLE", "SELECT_SESSION_CHANGED",
		"SELECT_SCHEMA_UNVERIFIED", "SELECT_FLOOR_UNAVAILABLE",
		"SELECT_FLOOR_HEAD_UNVERIFIED", "SELECT_POLICY_UNAVAILABLE",
		"SELECT_WRITE_UNVERIFIED"}
	if stage > 0 && stage < uint32(len(stages)) {
		return stages[stage]
	}
	return ""
}

func windowsRelayCapacityPlanRouteReason(stage uint32) string {
	stages := [...]string{"", "PLAN_REQUEST_UNVERIFIED", "PLAN_SESSION_UNAVAILABLE",
		"PLAN_HOST_LOCK_UNAVAILABLE", "PLAN_SCHEMA_UNVERIFIED",
		"PLAN_SELECTION_UNVERIFIED", "PLAN_FLOOR_UNAVAILABLE",
		"PLAN_FLOOR_UNVERIFIED", "PLAN_POLICY_UNAVAILABLE",
		"PLAN_POLICY_STATE_UNVERIFIED", "PLAN_POLICY_MATCH_UNVERIFIED",
		"PLAN_RESPONSE_LIMIT_UNVERIFIED", "PLAN_SESSION_CHANGED"}
	if stage > 0 && stage < uint32(len(stages)) {
		return stages[stage]
	}
	return ""
}

func windowsRelayCapacityQuiesceReason(stage uint32) string {
	stages := [...]string{"", "QUIESCE_PRECHECK_UNVERIFIED", "QUIESCE_SESSION_UNVERIFIED",
		"QUIESCE_REQUEST_UNVERIFIED", "QUIESCE_OPERATOR_PROOF_UNVERIFIED",
		"QUIESCE_HOST_LOCK_UNAVAILABLE", "QUIESCE_OPERATOR_UNVERIFIED",
		"QUIESCE_INTENT_UNVERIFIED", "QUIESCE_FLOOR_UNVERIFIED",
		"QUIESCE_REQUEST_EXPIRED", "QUIESCE_OPERATION_UNVERIFIED",
		"QUIESCE_DIRECTORY_UNVERIFIED", "QUIESCE_MARKER_UNVERIFIED",
		"QUIESCE_KEY_UNVERIFIED", "QUIESCE_REPLY_UNVERIFIED",
		"QUIESCE_INSTALLED_READ_UNVERIFIED", "QUIESCE_FLOOR_READ_UNVERIFIED",
		"QUIESCE_PROVISION_READ_UNVERIFIED", "QUIESCE_INSTALLED_CONTENT_UNVERIFIED",
		"QUIESCE_FLOOR_CONTENT_UNVERIFIED", "QUIESCE_FLOOR_PROTOCOL_UNVERIFIED",
		"QUIESCE_FLOOR_AUTHORITY_UNVERIFIED", "QUIESCE_FLOOR_HEAD_UNVERIFIED",
		"QUIESCE_PROVISION_CONTENT_UNVERIFIED", "QUIESCE_POLICY_UNVERIFIED",
		"QUIESCE_KEY_PRECHECK_UNVERIFIED", "QUIESCE_KEY_FLOOR_UNVERIFIED",
		"QUIESCE_KEY_LINEAGE_UNVERIFIED", "QUIESCE_KEY_DIRECTORY_CREATE_UNVERIFIED",
		"QUIESCE_KEY_DIRECTORY_SECURITY_UNVERIFIED", "QUIESCE_KEY_CONTROL_FLUSH_UNVERIFIED",
		"QUIESCE_KEY_DPAPI_UNVERIFIED", "QUIESCE_KEY_FILE_CREATE_UNVERIFIED",
		"QUIESCE_KEY_FILE_SECURITY_UNVERIFIED", "QUIESCE_KEY_FILE_WRITE_UNVERIFIED",
		"QUIESCE_KEY_DIRECTORY_FLUSH_UNVERIFIED", "QUIESCE_KEY_READBACK_UNVERIFIED",
		"QUIESCE_KEY_FINAL_WITNESS_UNVERIFIED"}
	if stage > 0 && stage < uint32(len(stages)) {
		return stages[stage]
	}
	return ""
}

// This read-only result reports a stable reason code, never a process ID,
// artifact path, key or protected authority value. A resident restart loses
// RAM detail but the retained cutover marker still reports quarantine.
func (owner *windowsRelayResidentOwner) capacityCutoverObservation(ctx context.Context) []byte {
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return nil
	}
	status := "NO_CUTOVER_ATTEMPT"
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	if _, err := os.Lstat(filepath.Join(control, windowsRelayCapacityOperatorIntentFile)); err == nil {
		status = "OPERATOR_REQUESTED_RELAY_CLOSED"
	} else if !errors.Is(err, os.ErrNotExist) {
		status = "RELAY_CUTOVER_STATE_UNVERIFIED"
	}
	marker := filepath.Join(control, windowsRelayHostCutoverFilename)
	if _, err := os.Lstat(marker); err == nil {
		status = "RELAY_CUTOVER_INCOMPLETE"
	} else if !errors.Is(err, os.ErrNotExist) {
		status = "RELAY_CUTOVER_STATE_UNVERIFIED"
	}
	if status == "NO_CUTOVER_ATTEMPT" {
		active := owner.communityCurrent.Load()
		var snapshot *windowsRelayCapacitySignedSnapshot
		if active != nil && active.session != nil {
			snapshot = active.session.capacitySnapshot.Load()
		}
		if active != nil && !active.plan.native &&
			active.plan.genesis != "" && active.live() {
			status = "COMMUNITY_GENESIS_REPIN_PENDING"
		} else if active != nil && !active.plan.native && active.live() &&
			(snapshot == nil || snapshot.f.state != "ABSENT" ||
				time.Since(snapshot.seenAt) < 0 || time.Since(snapshot.seenAt) > 5*time.Second) {
			status = "COMMUNITY_OBSERVATION_PENDING"
		} else if active != nil && !active.plan.native && active.live() {
			// Readiness is only informational. The operator path still rechecks
			// the exact image, F and policy before creating any durable intent.
			status = "COMMUNITY_PINNED_RELAY_CLOSED"
		} else {
			// These stages expose no process ID, path or authority value.
			stages := [...]string{"NO_CUTOVER_ATTEMPT", "COMMUNITY_JOB_UNVERIFIED",
				"COMMUNITY_PLAN_UNVERIFIED", "COMMUNITY_IMAGE_UNVERIFIED",
				"COMMUNITY_PROCESS_UNVERIFIED", "COMMUNITY_PIPE_UNVERIFIED",
				"COMMUNITY_DISCOVERY_UNVERIFIED", "COMMUNITY_SESSION_UNVERIFIED",
				"COMMUNITY_PUBLISH_UNVERIFIED", "COMMUNITY_WRAPPER_UNVERIFIED",
				"COMMUNITY_WORKER_UNVERIFIED", "COMMUNITY_JOB_ROOT_UNVERIFIED",
				"COMMUNITY_JOB_LAUNCHER_UNVERIFIED", "COMMUNITY_JOB_REGISTRATION_UNVERIFIED",
				"COMMUNITY_JOB_PROCESS_UNVERIFIED", "COMMUNITY_JOB_TOKEN_UNVERIFIED",
				"COMMUNITY_JOB_SNAPSHOT_UNVERIFIED", "COMMUNITY_JOB_RECHECK_UNVERIFIED",
				"COMMUNITY_PLAN_ROOT_UNVERIFIED", "COMMUNITY_PLAN_WORKER_UNVERIFIED",
				"COMMUNITY_PLAN_FILES_UNVERIFIED", "COMMUNITY_PLAN_FLOOR_UNVERIFIED",
				"COMMUNITY_PLAN_TIMEOUT", "COMMUNITY_PLAN_REQUEST_UNVERIFIED",
				"COMMUNITY_PLAN_LOCK_UNVERIFIED", "COMMUNITY_PLAN_AUTHORITY_UNVERIFIED",
				"COMMUNITY_PLAN_WORKER_FILES_UNVERIFIED", "COMMUNITY_PLAN_WORKER_FLOOR_UNVERIFIED",
				"COMMUNITY_PLAN_RESPONSE_UNVERIFIED", "COMMUNITY_PLAN_INSTALL_ROOT_UNVERIFIED",
				"COMMUNITY_PLAN_SHIPPED_WORKER_UNVERIFIED", "COMMUNITY_PLAN_INSTALL_MARKER_UNVERIFIED",
				"COMMUNITY_PLAN_SCRIPT_PIN_UNVERIFIED", "COMMUNITY_PLAN_RUNTIME_PIN_UNVERIFIED",
				"COMMUNITY_PLAN_HOST_PIN_UNVERIFIED", "COMMUNITY_PLAN_SYSTEM_ROOT_UNVERIFIED",
				"COMMUNITY_PLAN_EXEC_UNVERIFIED", "COMMUNITY_PLAN_FRAME_UNVERIFIED",
				"COMMUNITY_PLAN_DECODE_UNVERIFIED", "COMMUNITY_PLAN_PRECHECK_UNVERIFIED",
				"COMMUNITY_PLAN_START_UNVERIFIED", "COMMUNITY_PLAN_EXIT_UNVERIFIED",
				"COMMUNITY_PLAN_WAIT_UNVERIFIED",
				"COMMUNITY_PLAN_SCOPE_UNVERIFIED", "COMMUNITY_PLAN_TRUST_UNVERIFIED",
				"COMMUNITY_PLAN_LAUNCH_UNVERIFIED"}
			stage := owner.communityPinLastFailed.Load()
			if stage == 0 {
				stage = owner.communityPinStage.Load()
			}
			if stage < uint32(len(stages)) {
				status = stages[stage]
			}
		}
	}
	if status == "COMMUNITY_PINNED_RELAY_CLOSED" {
		if reason := windowsRelayCapacityPrepareReason(owner.capacityPrepareStage.Load()); reason != "" {
			status = reason
		}
	}
	switch owner.capacityCutoverStatus.Load() {
	case windowsRelayCutoverStopping:
		status = "RELAY_OLD_SERVER_STOPPING"
	case windowsRelayCutoverStopUnverified:
		status = "RELAY_OLD_SERVER_STOP_UNVERIFIED"
	case windowsRelayCutoverOldStopped:
		status = "RELAY_OLD_SERVER_STOPPED"
	case windowsRelayCutoverRestartUnverified:
		status = "COMMUNITY_RESTART_UNVERIFIED"
	case windowsRelayCutoverCommunityRunning:
		status = "COMMUNITY_RUNNING_RELAY_QUARANTINED"
	}
	lastFailure := ""
	if status == "OPERATOR_REQUESTED_RELAY_CLOSED" {
		lastFailure = windowsRelayCapacityPrepareReason(owner.capacityPrepareFailed.Load())
	} else if status == "COMMUNITY_RUNNING_RELAY_QUARANTINED" {
		lastFailure = windowsRelayCapacityContinueReason(owner.capacityContinueFailed.Load())
	}
	nativeProcessPinned := false
	nativeBootstrapIssued := false
	planRouteFailure := ""
	var planRouteStage uint32
	var resourceRouteStage uint32
	var denyTransitionStage uint32
	var denyCapabilityStage uint32
	var nativeActive *windowsRelayPinnedCommunitySession
	if active := owner.communityCurrent.Load(); active != nil && active.plan.native &&
		active.session != nil && active.live() {
		nativeActive = active
		nativeProcessPinned = true
		planRouteStage = active.session.planRouteStage.Load()
		planRouteFailure = windowsRelayCapacityPlanRouteReason(planRouteStage)
		resourceRouteStage = active.session.resourceRouteStage.Load()
		denyTransitionStage = active.session.denyTransitionStage.Load()
		denyCapabilityStage = active.session.denyCapabilityStage.Load()
		active.session.mu.Lock()
		nativeBootstrapIssued = active.session.issued
		active.session.mu.Unlock()
	}
	nativePinned := nativeProcessPinned && nativeBootstrapIssued &&
		owner.communityCurrent.Load() == nativeActive && nativeActive.live()
	liveSnapshotHeadDiffers := false
	var liveSnapshotAgeMS int64
	liveSnapshotCommandRevision := ""
	if nativePinned {
		if snapshot := nativeActive.session.populatedSnapshot.Load(); snapshot != nil && snapshot.cCommand != nil {
			liveSnapshotHeadDiffers = windowsRelayCapacityRecordString(snapshot.cCommand, "hostAuthorityHead") != snapshot.f.digest
			liveSnapshotAgeMS = time.Since(snapshot.seenAt).Milliseconds()
			liveSnapshotCommandRevision = windowsRelayCapacityRecordString(snapshot.cCommand, "commandRevision")
		}
	}
	nativeOpenConfirmed := false
	nativeCommandPhase := ""
	var nativeCommandReadStage uint32
	if nativePinned {
		nativeCommandReadStage = 1
		user, userErr := windows.GetCurrentProcessToken().GetTokenUser()
		if userErr == nil && user.User.Sid != nil && user.User.Sid.IsValid() {
			nativeCommandReadStage = 2
			readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			lease, lockErr := acquireWindowsRelayHostOperationLock(readCtx, owner.root)
			if lockErr == nil {
				nativeCommandReadStage = 3
				commandRoot, valid := windowsRelayCapacityProtectedRoot(lease.control,
					windowsRelayCapacityCommandRoot)
				if valid && commandRoot != "" {
					nativeCommandReadStage = 4
					identity, identityErr := openWindowsRelayCapacityHostIdentity(lease.control,
						nativeActive.plan.binding.Project, user.User.Sid)
					if identityErr == nil {
						nativeCommandReadStage = 5
						journal, journalErr := openWindowsRelayCapacityCommandJournal(lease.control,
							identity, user.User.Sid)
						if journalErr == nil {
							nativeCommandReadStage = 6
							records, readErr := journal.readLocked()
							if readErr == nil && len(records) != 0 {
								nativeCommandReadStage = 7
								nativeCommandPhase = windowsRelayCapacityRecordString(records[len(records)-1], "phase")
								nativeOpenConfirmed = nativeCommandPhase == "OPEN_CONFIRMED"
							}
							clear(journal.key[:])
						}
					}
				}
				lease.close()
			}
			cancel()
		}
	}
	schemaPhase := ""
	if nativePinned {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err == nil && user.User.Sid.IsValid() {
			_, _, phase, ok := readWindowsRelayCapacitySchemaScope(owner.root, user.User.Sid,
				nativeActive.session.binding, nativeActive.session.runtimeID,
				windowsRelayInstalledArtifactDigest(nativeActive.plan.imageSHA256))
			if ok && owner.communityCurrent.Load() == nativeActive && nativeActive.live() {
				schemaPhase = phase
			}
		}
	}
	pinStage := owner.communityPinLastFailed.Load()
	if pinStage == 0 {
		pinStage = owner.communityPinStage.Load()
	}
	body, _ := json.Marshal(struct {
		Reason                      string `json:"reason"`
		LastFailure                 string `json:"lastFailure,omitempty"`
		QuiesceFailure              string `json:"quiesceFailure,omitempty"`
		QuiesceMarkerStage          uint32 `json:"quiesceMarkerStage,omitempty"`
		ContinueProofStage          uint32 `json:"continueProofStage,omitempty"`
		SelectFailure               string `json:"selectFailure,omitempty"`
		PrepareStage                uint32 `json:"prepareStage,omitempty"`
		PrepareFailed               uint32 `json:"prepareFailed,omitempty"`
		FirstPolicyStage            uint32 `json:"firstPolicyStage,omitempty"`
		FirstPolicyFailed           uint32 `json:"firstPolicyFailed,omitempty"`
		SuccessorPolicyStage        uint32 `json:"successorPolicyStage,omitempty"`
		SuccessorPolicyFailed       uint32 `json:"successorPolicyFailed,omitempty"`
		SuccessorOpenStage          uint32 `json:"successorOpenStage,omitempty"`
		SuccessorOpenFailed         uint32 `json:"successorOpenFailed,omitempty"`
		OpenConfirmStage            uint32 `json:"openConfirmStage,omitempty"`
		LiveAuthorityStage          uint32 `json:"liveAuthorityStage,omitempty"`
		LiveAuthorityDetail         uint32 `json:"liveAuthorityDetail,omitempty"`
		RestartFStage               uint32 `json:"restartFStage,omitempty"`
		LiveSnapshotHeadDiffers     bool   `json:"liveSnapshotHeadDiffers"`
		LiveSnapshotAgeMS           int64  `json:"liveSnapshotAgeMS"`
		LiveSnapshotCommandRevision string `json:"liveSnapshotCommandRevision,omitempty"`
		PlanRouteFailure            string `json:"planRouteFailure,omitempty"`
		PlanRouteStage              uint32 `json:"planRouteStage,omitempty"`
		ResourceRouteStage          uint32 `json:"resourceRouteStage,omitempty"`
		DenyTransitionStage         uint32 `json:"denyTransitionStage,omitempty"`
		DenyCapabilityStage         uint32 `json:"denyCapabilityStage,omitempty"`
		NativeProcessPinned         bool   `json:"nativeProcessPinned"`
		NativeBootstrapIssued       bool   `json:"nativeBootstrapIssued"`
		NativePinned                bool   `json:"nativePinned"`
		NativeOpenConfirmed         bool   `json:"nativeOpenConfirmed"`
		NativeCommandPhase          string `json:"nativeCommandPhase,omitempty"`
		NativeCommandReadStage      uint32 `json:"nativeCommandReadStage,omitempty"`
		NativeStatusStage           uint32 `json:"nativeStatusStage,omitempty"`
		NativeOfferStage            uint32 `json:"nativeOfferStage,omitempty"`
		SchemaPhase                 string `json:"schemaPhase,omitempty"`
		PinStage                    uint32 `json:"pinStage"`
		PinExitReason               uint32 `json:"pinExitReason,omitempty"`
		ReadyRecoveryStage          uint32 `json:"readyRecoveryStage,omitempty"`
	}{status, lastFailure, windowsRelayCapacityQuiesceReason(owner.capacityQuiesceFailed.Load()),
		owner.capacityMarkerStage.Load(),
		owner.capacityContinueProof.Load(),
		windowsRelayCapacitySelectReason(owner.capacitySelectFailed.Load()),
		owner.capacityPrepareStage.Load(),
		owner.capacityPrepareFailed.Load(),
		owner.capacityFirstPolicyStage.Load(),
		owner.capacityFirstPolicyFailed.Load(),
		owner.capacitySuccessorPolicyStage.Load(),
		owner.capacitySuccessorPolicyFailed.Load(),
		owner.capacitySuccessorOpenStage.Load(),
		owner.capacitySuccessorOpenFailed.Load(),
		owner.capacityOpenConfirmStage.Load(),
		owner.capacityLiveAuthorityStage.Load(),
		owner.capacityLiveAuthorityDetail.Load(),
		owner.capacityRestartFStage.Load(),
		liveSnapshotHeadDiffers,
		liveSnapshotAgeMS,
		liveSnapshotCommandRevision,
		planRouteFailure,
		planRouteStage,
		resourceRouteStage,
		denyTransitionStage,
		denyCapabilityStage,
		nativeProcessPinned, nativeBootstrapIssued, nativePinned, nativeOpenConfirmed, nativeCommandPhase, nativeCommandReadStage, owner.nativeStatusStage.Load(), owner.nativeOfferStage.Load(), schemaPhase, pinStage, owner.communityPinExitReason.Load(),
		owner.readyRecoveryStage.Load()})
	return body
}
