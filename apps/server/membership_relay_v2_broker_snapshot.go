package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var errRelayV2BrokerSnapshot = errors.New("relay v2 broker snapshot unavailable")

type relayV2BrokerSnapshotFile struct {
	name   string
	info   fs.FileInfo
	size   int64
	digest [32]byte
}

// The exclusive generation lease and protected parent directory are required
// by the caller. Embedded NATS may write recovery metadata on startup even
// when stream creation is disabled, so only this disposable copy is opened.
func copyStoppedRelayV2BrokerSnapshot(ctx context.Context, source string, maxBytes int64) (string, func(), error) {
	if !filepath.IsAbs(source) || maxBytes <= 0 {
		return "", nil, errRelayV2BrokerSnapshot
	}
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil || !filepath.IsAbs(resolved) || !relayV2BrokerSnapshotSourcePinned(source, resolved) {
		return "", nil, errRelayV2BrokerSnapshot
	}
	pinned, err := os.Stat(source)
	if err != nil {
		return "", nil, errRelayV2BrokerSnapshot
	}
	resolvedInfo, err := os.Stat(resolved)
	if err != nil || !pinned.IsDir() || !os.SameFile(pinned, resolvedInfo) {
		return "", nil, errRelayV2BrokerSnapshot
	}
	source = resolved
	parent, err := relayV2BrokerSnapshotParent(source)
	if err != nil {
		return "", nil, errRelayV2BrokerSnapshot
	}
	target, err := os.MkdirTemp(parent, ".pawtalk-f7-verify-*")
	if err != nil {
		return "", nil, errRelayV2BrokerSnapshot
	}
	cleanup := func() { _ = os.RemoveAll(target) }
	if err := os.Chmod(target, 0700); err != nil {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	if !relayV2BrokerSnapshotDirectorySecure(parent, target) {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	before, err := scanRelayV2BrokerSnapshot(ctx, source, maxBytes)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	sourceRoot, err := os.OpenRoot(source)
	if err != nil {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	defer sourceRoot.Close()
	targetRoot, err := os.OpenRoot(target)
	if err != nil {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	defer targetRoot.Close()
	for _, entry := range before {
		if err := ctx.Err(); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := targetRoot.MkdirAll(filepath.Dir(entry.name), 0700); err != nil {
			cleanup()
			return "", nil, errRelayV2BrokerSnapshot
		}
		in, err := sourceRoot.Open(entry.name)
		if err != nil {
			cleanup()
			return "", nil, errRelayV2BrokerSnapshot
		}
		actual, statErr := in.Stat()
		if statErr != nil || !actual.Mode().IsRegular() || !os.SameFile(entry.info, actual) || actual.Size() != entry.size {
			in.Close()
			cleanup()
			return "", nil, errRelayV2BrokerSnapshot
		}
		out, err := targetRoot.OpenFile(entry.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			in.Close()
			cleanup()
			return "", nil, errRelayV2BrokerSnapshot
		}
		digest := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(out, digest), io.LimitReader(in, entry.size+1))
		closeOut, closeIn := out.Close(), in.Close()
		if copyErr != nil || closeOut != nil || closeIn != nil || written != entry.size ||
			!slices.Equal(digest.Sum(nil), entry.digest[:]) {
			cleanup()
			return "", nil, errRelayV2BrokerSnapshot
		}
	}
	after, err := scanRelayV2BrokerSnapshot(ctx, source, maxBytes)
	if err != nil || !sameRelayV2BrokerSnapshotManifest(before, after) || !sameRelayV2BrokerSnapshotIdentity(before, after) {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	copied, err := scanRelayV2BrokerSnapshot(ctx, target, maxBytes)
	if err != nil || !sameRelayV2BrokerSnapshotManifest(before, copied) {
		cleanup()
		return "", nil, errRelayV2BrokerSnapshot
	}
	return target, cleanup, nil
}

func scanRelayV2BrokerSnapshot(ctx context.Context, directory string, maxBytes int64) ([]relayV2BrokerSnapshotFile, error) {
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil || !filepath.IsAbs(resolved) {
		return nil, errRelayV2BrokerSnapshot
	}
	info, err := os.Stat(directory)
	if err != nil {
		return nil, errRelayV2BrokerSnapshot
	}
	resolvedInfo, err := os.Stat(resolved)
	if err != nil || !os.SameFile(info, resolvedInfo) {
		return nil, errRelayV2BrokerSnapshot
	}
	directory = resolved
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errRelayV2BrokerSnapshot
	}
	defer root.Close()
	var files []relayV2BrokerSnapshotFile
	var total int64
	err = filepath.WalkDir(directory, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || ctx.Err() != nil {
			return errRelayV2BrokerSnapshot
		}
		rel, err := filepath.Rel(directory, path)
		if err != nil || rel == "." {
			return err
		}
		if rel == ".pawtalk-writer" {
			return nil
		} // exclusively held lease token, not NATS data
		if strings.HasPrefix(rel, ".pawtalk-f7-verify-") {
			return errRelayV2BrokerSnapshot
		}
		info, err := root.Lstat(rel)
		if err != nil || entry.Type()&os.ModeSymlink != 0 || info.Mode()&os.ModeSymlink != 0 {
			return errRelayV2BrokerSnapshot
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > maxBytes-total || len(files) >= 100000 {
			return errRelayV2BrokerSnapshot
		}
		file, err := root.Open(rel)
		if err != nil {
			return errRelayV2BrokerSnapshot
		}
		opened, statErr := file.Stat()
		if statErr != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() != info.Size() {
			file.Close()
			return errRelayV2BrokerSnapshot
		}
		h := sha256.New()
		read, readErr := io.Copy(h, io.LimitReader(file, info.Size()+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || read != info.Size() {
			return errRelayV2BrokerSnapshot
		}
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		files = append(files, relayV2BrokerSnapshotFile{name: rel, info: info, size: info.Size(), digest: digest})
		total += info.Size()
		return nil
	})
	if err != nil {
		return nil, errRelayV2BrokerSnapshot
	}
	slices.SortFunc(files, func(a, b relayV2BrokerSnapshotFile) int { return compareRelayV2Names(a.name, b.name) })
	return files, nil
}

func compareRelayV2Names(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func sameRelayV2BrokerSnapshotManifest(a, b []relayV2BrokerSnapshotFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].name != b[i].name || a[i].size != b[i].size || a[i].digest != b[i].digest {
			return false
		}
	}
	return true
}

func sameRelayV2BrokerSnapshotIdentity(a, b []relayV2BrokerSnapshotFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !os.SameFile(a[i].info, b[i].info) {
			return false
		}
	}
	return true
}

func relayV2BrokerSnapshotDigest(files []relayV2BrokerSnapshotFile) [32]byte {
	h := sha256.New()
	for _, file := range files {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(file.name)))
		h.Write(size[:])
		h.Write([]byte(file.name))
		binary.BigEndian.PutUint64(size[:], uint64(file.size))
		h.Write(size[:])
		h.Write(file.digest[:])
	}
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}
