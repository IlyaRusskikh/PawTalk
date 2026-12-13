package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

var (
	errWindowsCommunityStartUnverified = errors.New("saved Windows Community start state could not be verified")
	errWindowsCommunityStartTimeout    = errors.New("Windows Community start verification timed out")
)

func windowsCommunityStartStateEvidence(control string, read func(string, int64) ([]byte, error)) (bool, error) {
	const installedLimit = 4 * 1024 * 1024
	for _, file := range []struct {
		name  string
		limit int64
	}{
		{"runtime.json", installedLimit + 65536},
		{"installed.json", installedLimit},
	} {
		raw, err := read(filepath.Join(control, file.name), file.limit)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		fields, err := windowsRelayPlanJSONObject(raw)
		if err != nil {
			return false, err
		}
		if file.name == "runtime.json" {
			fields, err = windowsRelayPlanJSONObject(fields["state"])
			if err != nil {
				return false, err
			}
		}
		activated, hasActivation := fields["relayRecoveryActivated"]
		_, hasRestore := fields["relayRoomRestoreOperation"]
		if hasRestore || hasActivation && string(activated) != "false" {
			return true, nil
		}
	}
	return false, nil
}

func prepareWindowsOrdinaryServerStart(root string, preflight func(string) error) (bool, error) {
	found, err := windowsRetainedRelayRecoveryEvidence(root)
	if !found && err == nil {
		var control string
		control, err = filepath.Abs(filepath.Join(root, "var", "lib", "pawtalk-manager"))
		// Treat clues in the protected selection as evidence even if separate
		// recovery records were lost. Only Python can qualify the actual image.
		if err == nil {
			found, err = windowsCommunityStartStateEvidence(control, func(path string, limit int64) ([]byte, error) {
				if _, err := os.Lstat(path); err != nil {
					return nil, err
				}
				return readWindowsRelayPlanFile(path, limit, windowsRelayRegistrationAnchorSecurity)
			})
		}
	}
	if err != nil {
		return false, errors.Join(errWindowsCommunityStartUnverified, err)
	}
	if !found {
		return false, nil
	}
	if err := preflight(root); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return false, errors.Join(errWindowsCommunityStartTimeout, err)
		}
		return false, errors.Join(errWindowsCommunityStartUnverified, err)
	}
	return true, nil
}

func windowsCommunityStartPreflight(root string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The service's run-server child uses this same installed bootstrap.
	// Never fall back to a controller selected by historical pointers.
	err := python(ctx, windowsManagerBootstrapScript(), "--root", root, "prepare-windows-community-start").Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
