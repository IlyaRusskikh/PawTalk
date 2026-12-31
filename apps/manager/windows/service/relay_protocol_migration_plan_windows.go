//go:build windows

package main

import (
	"context"
	"errors"
	"time"
)

// The ordinary installed-plan reader remains strict. This separate shipped
// worker path is used only while the SCM Server is stopped under the enrolled
// launch fence; Host F and the retained intent are rechecked under the native
// operation lock before any transition.
func inspectWindowsRelayMigrationPlanWorker(ctx context.Context, install string,
	request windowsRelayInstalledPlanRequest) (windowsRelayInstalledPlanResponse, error) {
	var reply windowsRelayInstalledPlanResponse
	err := withShippedWindowsRelayWorker(install, func(script string, env []string) error {
		command := python(ctx, script, "--inspect-migration-plan")
		command.Dir, command.Env = install, env
		var callErr error
		reply, callErr = exchangeWindowsRelayInstalledPlan(command, request)
		return callErr
	})
	return reply, err
}

func (owner *windowsRelayResidentOwner) inspectStoppedMigrationInstalledPlan(ctx context.Context,
	verifyStopped func() error) (windowsRelayQualifiedInstalledPlan, error) {
	var denied windowsRelayQualifiedInstalledPlan
	if owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil || verifyStopped == nil ||
		verifyStopped() != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	root, local := windowsRelayLocalLaunchPath(owner.root)
	if !local || !windowsRelayExistingParkRoot(root) {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	return chooseWindowsRelayStoppedMigrationPlan(ctx, verifyStopped,
		func() (windowsRelayQualifiedInstalledPlan, error) { return owner.inspectInstalledPlan(ctx) },
		func() (windowsRelayQualifiedInstalledPlan, error) {
			request, err := newWindowsRelayInstalledPlanRequest(root)
			if err != nil {
				return denied, errWindowsRelayProtocolMigrationDrive
			}
			request.Schema = windowsRelayRuntimePlanSchema
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			reply, err := inspectWindowsRelayMigrationPlanWorker(call, base(), request)
			if err != nil || call.Err() != nil || owner.life.Err() != nil || verifyStopped() != nil || reply.AuthorityMode != "native" {
				return denied, errors.Join(errWindowsRelayProtocolMigrationDrive, err, call.Err())
			}
			qualified, err := qualifyWindowsRelayInstalledPlan(root, reply,
				windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity)
			if err != nil || verifyStopped() != nil || call.Err() != nil {
				return denied, errors.Join(errWindowsRelayProtocolMigrationDrive, err, call.Err())
			}
			qualified.native = true
			return qualified, nil
		})
}

func chooseWindowsRelayStoppedMigrationPlan(ctx context.Context, verifyStopped func() error,
	ordinary, special func() (windowsRelayQualifiedInstalledPlan, error)) (windowsRelayQualifiedInstalledPlan, error) {
	var denied windowsRelayQualifiedInstalledPlan
	if ctx == nil || ctx.Err() != nil || verifyStopped == nil || verifyStopped() != nil ||
		ordinary == nil || special == nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	if plan, err := ordinary(); err == nil {
		if !plan.native || verifyStopped() != nil {
			return denied, errWindowsRelayProtocolMigrationDrive
		}
		return plan, nil
	}
	plan, err := special()
	if err != nil || !plan.native || verifyStopped() != nil || ctx.Err() != nil {
		return denied, errors.Join(errWindowsRelayProtocolMigrationDrive, err, ctx.Err())
	}
	return plan, nil
}
