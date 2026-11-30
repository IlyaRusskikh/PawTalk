package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

type windowsRelayWorkerBinding struct {
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
	RuntimeID  string `json:"runtimeId"`
}

type windowsRelayAuthorityWorker struct {
	context context.Context
	cancel  context.CancelFunc
	exited  <-chan struct{}
	input   io.Writer
	output  io.Reader
}

func (worker *windowsRelayAuthorityWorker) stop() {
	worker.cancel()
	<-worker.exited
}

// The ordinary Windows services do not call this. A qualified launcher may
// use it only with an endpoint produced by the native trusted constructor.
// The Python worker must independently qualify its installed artifact and
// durable scope before the existing named pipe dispatch starts.
func (host *windowsRelayHostPipe) serveWithDurableAuthority(ctx context.Context,
	binding windowsRelayWorkerBinding, secret [32]byte) error {
	if host.root == "" {
		host.close()
		return errWindowsRelayPeer
	}
	script, err := shippedWindowsRelayWorker(base())
	if err != nil {
		host.close()
		return err
	}
	worker, err := startWindowsRelayAuthorityWorker(ctx, host.process, binding, secret,
		func(ctx context.Context, handles []string) *exec.Cmd {
			return python(ctx, script, append([]string{host.root}, handles...)...)
		})
	if err != nil {
		host.close()
		return err
	}
	defer worker.stop()
	return host.serve(worker.context, worker.exchange)
}

// Relay uses the controller shipped with the Windows installer. Shared bundle
// pointers may legitimately select an older controller that has no worker.
func shippedWindowsRelayWorker(installer string) (string, error) {
	path := installer
	for _, directory := range []string{"bootstrap", "manager", "pawtalk_manager"} {
		path = filepath.Join(path, directory)
		attributes, err := windows.GetFileAttributes(wide(path))
		if err != nil || attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
			return "", errors.New("protected Windows Relay worker directory is unavailable")
		}
	}
	for _, file := range []string{"controller.py", "relay_host_worker.py"} {
		attributes, err := windows.GetFileAttributes(wide(filepath.Join(path, file)))
		if err != nil || attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
			return "", errors.New("protected Windows Relay worker files are unavailable")
		}
	}
	return filepath.Join(path, "relay_host_worker.py"), nil
}

func startWindowsRelayAuthorityWorker(ctx context.Context, server windows.Handle, binding windowsRelayWorkerBinding,
	secret [32]byte, command func(context.Context, []string) *exec.Cmd) (*windowsRelayAuthorityWorker, error) {
	return startWindowsRelayAuthorityWorkerWithLoss(ctx, server, binding, secret, command, nil)
}

func startWindowsRelayAuthorityWorkerWithLoss(ctx context.Context, server windows.Handle, binding windowsRelayWorkerBinding,
	secret [32]byte, command func(context.Context, []string) *exec.Cmd, observeStop func()) (*windowsRelayAuthorityWorker, error) {
	if ctx.Err() != nil || !windowsRelayProcessAlive(server) || secret == ([32]byte{}) {
		return nil, errWindowsRelayPeer
	}
	scope, err := json.Marshal(binding)
	if err != nil || len(scope)+len(secret) > windowsRelayFrameLimit {
		return nil, errWindowsRelayPeer
	}
	current := windows.CurrentProcess()
	handles := make([]syscall.Handle, 0, 2)
	args := make([]string, 0, 2)
	for _, source := range []windows.Handle{current, server} {
		var handle windows.Handle
		if err := windows.DuplicateHandle(current, source, current, &handle,
			windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, true, 0); err != nil {
			return nil, err
		}
		defer windows.CloseHandle(handle)
		handles = append(handles, syscall.Handle(handle))
		args = append(args, strconv.FormatUint(uint64(handle), 10))
	}
	lifetime, cancelWorker := context.WithCancel(ctx)
	stop := func() {
		if observeStop != nil {
			observeStop()
		}
		cancelWorker()
	}
	cmd := command(lifetime, args)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = handles
	incoming, err := cmd.StdinPipe()
	if err != nil {
		stop()
		return nil, err
	}
	outgoing, err := cmd.StdoutPipe()
	if err != nil {
		stop()
		incoming.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		stop()
		incoming.Close()
		outgoing.Close()
		return nil, err
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		stop()
		close(exited)
	}()
	worker := &windowsRelayAuthorityWorker{context: lifetime, cancel: stop, exited: exited, input: incoming, output: outgoing}
	boot, cancel := context.WithTimeout(lifetime, windowsRelayCallLimit)
	defer cancel()
	stopBoot := context.AfterFunc(boot, stop)
	defer stopBoot()
	launch := append(secret[:], scope...)
	defer clear(launch)
	if err := writeWindowsRelayWorkerFrame(worker.input, launch); err != nil {
		worker.stop()
		return nil, errWindowsRelayPeer
	}
	ready, err := readWindowsRelayWorkerFrame(worker.output)
	if err != nil || string(ready) != "ready" || boot.Err() != nil {
		worker.stop()
		return nil, errWindowsRelayPeer
	}
	return worker, nil
}

func (worker *windowsRelayAuthorityWorker) exchange(ctx context.Context, request []byte, live func() bool) ([]byte, error) {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || worker.context.Err() != nil || !live() || len(request) == 0 || len(request) > windowsRelayFrameLimit {
		return nil, errWindowsRelayPeer
	}
	stopWait := context.AfterFunc(ctx, worker.cancel)
	defer stopWait()
	frame := binary.BigEndian.AppendUint64(make([]byte, 0, len(request)+8), uint64(deadline.UnixMilli()))
	frame = append(frame, request...)
	if err := writeWindowsRelayWorkerFrame(worker.input, frame); err != nil {
		worker.cancel()
		return nil, errWindowsRelayPeer
	}
	reply, err := readWindowsRelayWorkerFrame(worker.output)
	if err != nil {
		worker.cancel()
		return nil, errWindowsRelayPeer
	}
	if len(reply) == 0 || ctx.Err() != nil || !live() {
		return nil, errWindowsRelayPeer
	}
	return reply, nil
}

func writeWindowsRelayWorkerFrame(writer io.Writer, body []byte) error {
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, len(body)+4), uint32(len(body)))
	frame = append(frame, body...)
	defer clear(frame)
	if n, err := writer.Write(frame); err != nil {
		return err
	} else if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func readWindowsRelayWorkerFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size > windowsRelayFrameLimit {
		return nil, errors.New("invalid Relay worker response length")
	}
	body := make([]byte, size)
	_, err := io.ReadFull(reader, body)
	return body, err
}
