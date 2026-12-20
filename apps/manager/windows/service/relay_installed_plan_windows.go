package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

const windowsRelayInstalledPlanSchema = "pawtalk-windows-relay-plan-v1"
const windowsRelayObservationPlanSchema = "pawtalk-windows-relay-plan-v2"
const windowsRelayRuntimePlanSchema = "pawtalk-windows-relay-plan-v3"

var errWindowsRelayInstalledPlan = errors.New("qualified Windows Relay installed plan was rejected")

type windowsRelayPlanWorkerStage string

func (stage windowsRelayPlanWorkerStage) Error() string {
	return "Windows Relay plan worker: " + string(stage)
}

type windowsRelayPlanStderr struct{ data bytes.Buffer }

func (output *windowsRelayPlanStderr) Write(data []byte) (int, error) {
	const limit = 128
	remaining := limit - output.data.Len()
	if remaining > 0 {
		_, _ = output.data.Write(data[:min(len(data), remaining)])
	}
	return len(data), nil
}

type windowsRelayInstalledPlanRequest struct {
	Schema    string `json:"schema"`
	Nonce     string `json:"nonce"`
	Root      string `json:"root"`
	RuntimeID string `json:"runtimeId"`
}

type windowsRelayInstalledPlanResponse struct {
	windowsRelayInstalledPlanRequest
	Project, RelayID, Generation, Genesis, Version, Volume      string
	ArchiveSHA256, ServerSHA256, LiveKitSHA256, InstalledSHA256 string
	AuthorityMode, FloorSHA256                                  string
	ConfigSHA256, PublicIP, Port, ChatMaxMB, UpdateProxy        string
}

// Qualification describes a checked snapshot. A future launcher must verify
// the current authority again before starting the protected Server writer.
type windowsRelayQualifiedInstalledPlan struct {
	root, serverImage, workDir, liveKitImage, dataDir    string
	imageSHA256, liveKitSHA256                           [sha256.Size]byte
	binding                                              windowsRelayWorkerBinding
	genesis, stateBinding, archiveSHA256, floorSHA256    string
	configSHA256, publicIP, port, chatMaxMB, updateProxy string
	native                                               bool
}

func (owner *windowsRelayResidentOwner) inspectInstalledPlan(ctx context.Context) (windowsRelayQualifiedInstalledPlan, error) {
	return owner.inspectInstalledPlanWithStage(ctx, nil)
}

func (owner *windowsRelayResidentOwner) inspectInstalledPlanWithStage(ctx context.Context, stage func(uint32)) (windowsRelayQualifiedInstalledPlan, error) {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	denied := windowsRelayQualifiedInstalledPlan{}
	mark(18)
	root, local := windowsRelayLocalLaunchPath(owner.root)
	if !local || !windowsRelayExistingParkRoot(root) || owner.life.Err() != nil || ctx.Err() != nil {
		return denied, errWindowsRelayInstalledPlan
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	request, err := newWindowsRelayInstalledPlanRequest(root)
	if err != nil {
		return denied, err
	}
	request.Schema = windowsRelayRuntimePlanSchema
	limit, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	deactivate := context.AfterFunc(owner.life, cancel)
	defer deactivate()
	mark(19)
	snapshot, err := inspectWindowsRelayPlanWorkerWithStage(limit, base(), request, mark)
	if err != nil {
		var workerStage windowsRelayPlanWorkerStage
		if errors.Is(limit.Err(), context.DeadlineExceeded) {
			mark(22)
		} else if errors.As(err, &workerStage) {
			switch workerStage {
			case "PRECHECK":
				mark(39)
			case "REQUEST":
				mark(23)
			case "LOCK":
				mark(24)
			case "AUTHORITY":
				mark(25)
			case "FILES":
				mark(26)
			case "FILES_SCOPE":
				mark(43)
			case "FILES_TRUST":
				mark(44)
			case "FILES_LAUNCH":
				mark(45)
			case "FLOOR":
				mark(27)
			case "RESPONSE":
				mark(28)
			case "START":
				mark(40)
			case "EXIT":
				mark(41)
			case "WAIT":
				mark(42)
			}
		}
		return denied, err
	}
	mark(20)
	qualified, err := qualifyWindowsRelayInstalledPlan(root, snapshot, windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity)
	if err != nil || limit.Err() != nil || owner.life.Err() != nil {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err, limit.Err(), owner.life.Err())
	}
	if snapshot.AuthorityMode == "native" {
		mark(21)
		view, err := inspectWindowsRelayNativeHostFloor(limit, root)
		if err != nil || !windowsRelayNativeFloorMatchesInstalledPlan(qualified, snapshot, view) {
			return denied, errors.Join(errWindowsRelayInstalledPlan, err)
		}
		qualified.native = true
	}
	return qualified, nil
}

func windowsRelayNativeFloorMatchesInstalledPlan(plan windowsRelayQualifiedInstalledPlan,
	reply windowsRelayInstalledPlanResponse, view windowsRelayNativeFloorView) bool {
	return reply.AuthorityMode == "native" && view.floor.Project == plan.binding.Project &&
		view.floor.Authority.RelayID == plan.binding.RelayID &&
		view.floor.Authority.Generation == plan.binding.Generation &&
		view.floor.Authority.Pending == nil && view.floor.Authority.Quarantined == nil &&
		view.floor.Authority.Reset == nil && hex.EncodeToString(view.rawHash[:]) == reply.FloorSHA256
}

func newWindowsRelayInstalledPlanRequest(root string) (windowsRelayInstalledPlanRequest, error) {
	var nonce, runtimeID [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return windowsRelayInstalledPlanRequest{}, err
	}
	if _, err := rand.Read(runtimeID[:]); err != nil {
		return windowsRelayInstalledPlanRequest{}, err
	}
	if nonce == ([16]byte{}) || runtimeID == ([16]byte{}) || nonce == runtimeID {
		return windowsRelayInstalledPlanRequest{}, errWindowsRelayInstalledPlan
	}
	return windowsRelayInstalledPlanRequest{
		Schema: windowsRelayInstalledPlanSchema, Nonce: hex.EncodeToString(nonce[:]), Root: root,
		RuntimeID: hex.EncodeToString(runtimeID[:]),
	}, nil
}

func inspectWindowsRelayPlanWorker(ctx context.Context, install string, request windowsRelayInstalledPlanRequest) (windowsRelayInstalledPlanResponse, error) {
	return inspectWindowsRelayPlanWorkerWithStage(ctx, install, request, nil)
}

func inspectWindowsRelayPlanWorkerWithStage(ctx context.Context, install string,
	request windowsRelayInstalledPlanRequest, stage func(uint32)) (windowsRelayInstalledPlanResponse, error) {
	var reply windowsRelayInstalledPlanResponse
	err := withShippedWindowsRelayWorkerWithStage(install, func(script string, env []string) error {
		command := python(ctx, script, "--inspect-plan")
		command.Dir, command.Env = install, env
		var err error
		reply, err = exchangeWindowsRelayInstalledPlanWithStage(command, request, stage)
		return err
	}, stage)
	return reply, err
}

func withShippedWindowsRelayWorker(install string, run func(string, []string) error) error {
	return withShippedWindowsRelayWorkerWithStage(install, run, nil)
}

func withShippedWindowsRelayWorkerWithStage(install string, run func(string, []string) error,
	stage func(uint32)) error {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	mark(29)
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !strings.EqualFold(install, filepath.Join(programData, "PawTalk Server Manager")) {
		return errors.Join(errWindowsRelayInstalledPlan, err)
	}
	mark(30)
	script, err := shippedWindowsRelayWorker(install)
	if err != nil {
		return err
	}
	installMarker := filepath.Join(install, ".pawtalk-manager-install")
	mark(31)
	marker, err := readWindowsRelayPlanFile(installMarker, 64, windowsRelayPlanInstallerSecurity)
	if err != nil || string(marker) != "pawtalk-manager-install-v1" {
		return errors.Join(errWindowsRelayInstalledPlan, err)
	}
	// Hold the executable/script files and their local directories through the
	// one-shot response. The installer protects both these trees recursively.
	for index, path := range []string{script, filepath.Join(install, "runtime", "python.exe"), filepath.Join(install, "pawtalkctl.exe")} {
		mark(uint32(32 + index))
		file, parents, err := pinWindowsRelayPlanFile(path, windowsRelayPlanInstallerSecurity)
		if err != nil {
			return err
		}
		defer parents.close()
		defer file.Close()
		if !windowsRelayPlanInstallerParents(install, parents) {
			return errWindowsRelayInstalledPlan
		}
	}
	mark(35)
	systemRoot, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	return run(script, []string{"SystemRoot=" + systemRoot, "WINDIR=" + systemRoot,
		"PAWTALK_MANAGER_HOST=" + filepath.Join(install, "pawtalkctl.exe"), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1"})
}

type windowsRelayPlanOutput struct{ data bytes.Buffer }

func (output *windowsRelayPlanOutput) Write(data []byte) (int, error) {
	if len(data) > 4+windowsRelayFrameLimit-output.data.Len() {
		return 0, errWindowsRelayInstalledPlan
	}
	return output.data.Write(data)
}

func exchangeWindowsRelayInstalledPlan(command *exec.Cmd, request windowsRelayInstalledPlanRequest) (windowsRelayInstalledPlanResponse, error) {
	return exchangeWindowsRelayInstalledPlanWithStage(command, request, nil)
}

func exchangeWindowsRelayInstalledPlanWithStage(command *exec.Cmd,
	request windowsRelayInstalledPlanRequest, stage func(uint32)) (windowsRelayInstalledPlanResponse, error) {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	denied := windowsRelayInstalledPlanResponse{}
	body, err := json.Marshal(request)
	if err != nil || len(body) > windowsRelayFrameLimit {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	var input bytes.Buffer
	if err := writeWindowsRelayWorkerFrame(&input, body); err != nil {
		return denied, err
	}
	var output windowsRelayPlanOutput
	var stderr windowsRelayPlanStderr
	command.Stdin = &input
	command.Stdout = &output
	command.Stderr = &stderr
	command.WaitDelay = time.Second
	mark(36)
	if err := command.Run(); err != nil {
		if message := strings.TrimSpace(stderr.data.String()); strings.HasPrefix(message, "PAWTALK_RELAY_PLAN_STAGE=") {
			stage := windowsRelayPlanWorkerStage(strings.TrimPrefix(message, "PAWTALK_RELAY_PLAN_STAGE="))
			switch stage {
			case "PRECHECK", "REQUEST", "LOCK", "AUTHORITY", "FILES", "FILES_SCOPE", "FILES_TRUST", "FILES_LAUNCH", "FLOOR", "RESPONSE":
				return denied, errors.Join(errWindowsRelayInstalledPlan, err, stage)
			}
		}
		if errors.Is(err, exec.ErrWaitDelay) {
			return denied, errors.Join(errWindowsRelayInstalledPlan, err, windowsRelayPlanWorkerStage("WAIT"))
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return denied, errors.Join(errWindowsRelayInstalledPlan, err, windowsRelayPlanWorkerStage("EXIT"))
		}
		return denied, errors.Join(errWindowsRelayInstalledPlan, err, windowsRelayPlanWorkerStage("START"))
	}
	mark(37)
	response, err := readWindowsRelayWorkerFrame(&output.data)
	if err != nil || output.data.Len() != 0 {
		return denied, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	mark(38)
	return decodeWindowsRelayInstalledPlan(request, response)
}

func decodeWindowsRelayInstalledPlan(request windowsRelayInstalledPlanRequest, encoded []byte) (windowsRelayInstalledPlanResponse, error) {
	denied := windowsRelayInstalledPlanResponse{}
	if len(encoded) > windowsRelayFrameLimit {
		return denied, errWindowsRelayInstalledPlan
	}
	fields, err := windowsRelayPlanJSONObject(encoded)
	if err != nil {
		return denied, err
	}
	var reply windowsRelayInstalledPlanResponse
	shape := []struct {
		key string
		to  *string
	}{
		{"schema", &reply.Schema}, {"nonce", &reply.Nonce}, {"root", &reply.Root}, {"runtimeId", &reply.RuntimeID},
		{"project", &reply.Project}, {"relayId", &reply.RelayID}, {"generation", &reply.Generation}, {"genesis", &reply.Genesis},
		{"version", &reply.Version}, {"volume", &reply.Volume}, {"archiveSHA256", &reply.ArchiveSHA256},
		{"serverSHA256", &reply.ServerSHA256}, {"livekitSHA256", &reply.LiveKitSHA256}, {"installedSHA256", &reply.InstalledSHA256},
	}
	if request.Schema == windowsRelayObservationPlanSchema || request.Schema == windowsRelayRuntimePlanSchema {
		shape = append(shape, struct {
			key string
			to  *string
		}{"authorityMode", &reply.AuthorityMode}, struct {
			key string
			to  *string
		}{"floorSHA256", &reply.FloorSHA256})
	}
	if request.Schema == windowsRelayRuntimePlanSchema {
		shape = append(shape, struct {
			key string
			to  *string
		}{"configSHA256", &reply.ConfigSHA256},
			struct {
				key string
				to  *string
			}{"publicIP", &reply.PublicIP},
			struct {
				key string
				to  *string
			}{"port", &reply.Port},
			struct {
				key string
				to  *string
			}{"chatMaxMB", &reply.ChatMaxMB},
			struct {
				key string
				to  *string
			}{"updateProxy", &reply.UpdateProxy})
	}
	if len(fields) != len(shape) {
		return denied, errWindowsRelayInstalledPlan
	}
	for _, field := range shape {
		if !windowsRelayPlanString(fields[field.key], field.to) {
			return denied, errWindowsRelayInstalledPlan
		}
	}
	if (request.Schema != windowsRelayInstalledPlanSchema && request.Schema != windowsRelayObservationPlanSchema && request.Schema != windowsRelayRuntimePlanSchema) ||
		reply.Schema != request.Schema || reply.Nonce != request.Nonce || reply.RuntimeID != request.RuntimeID ||
		!windowsRelayLaunchHex(reply.Nonce, 32) || !windowsRelayLaunchHex(reply.RuntimeID, 32) ||
		!filepath.IsAbs(reply.Root) || !strings.EqualFold(reply.Root, filepath.Clean(reply.Root)) ||
		!strings.EqualFold(reply.Root, request.Root) ||
		!strings.HasPrefix(reply.Project, "pawtalk-") || !windowsRelayLaunchHex(strings.TrimPrefix(reply.Project, "pawtalk-"), 12) ||
		!validWindowsRelayPlanVersion(reply.Version) || !validWindowsRelayPlanVolume(reply.Project, reply.Volume) {
		return denied, errWindowsRelayInstalledPlan
	}
	for _, digest := range []string{reply.RelayID, reply.Generation, reply.ArchiveSHA256, reply.ServerSHA256, reply.LiveKitSHA256, reply.InstalledSHA256} {
		if !windowsRelayLaunchHex(digest, 64) {
			return denied, errWindowsRelayInstalledPlan
		}
	}
	if reply.Genesis != "" && !windowsRelayLaunchHex(reply.Genesis, 64) {
		return denied, errWindowsRelayInstalledPlan
	}
	if (request.Schema == windowsRelayObservationPlanSchema || request.Schema == windowsRelayRuntimePlanSchema) &&
		((reply.AuthorityMode != "native" && reply.AuthorityMode != "legacy") || !windowsRelayLaunchHex(reply.FloorSHA256, 64)) {
		return denied, errWindowsRelayInstalledPlan
	}
	if request.Schema == windowsRelayRuntimePlanSchema && !windowsRelayLaunchHex(reply.ConfigSHA256, 64) {
		return denied, errWindowsRelayInstalledPlan
	}
	return reply, nil
}

func validWindowsRelayPlanVersion(version string) bool {
	if !versionPattern.MatchString(version) {
		return false
	}
	_, pre, exists := strings.Cut(version, "-")
	if !exists {
		return true
	}
	for _, part := range strings.Split(pre, ".") {
		if part == "" || (len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "") {
			return false
		}
	}
	return true
}

func validWindowsRelayPlanVolume(project, volume string) bool {
	if volume == project {
		return true
	}
	restore, present := strings.CutPrefix(volume, project+"-restore-")
	return present && windowsRelayLaunchHex(restore, 12)
}

func windowsRelayPlanJSONObject(encoded []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(encoded) {
		return nil, errWindowsRelayInstalledPlan
	}
	input := json.NewDecoder(bytes.NewReader(encoded))
	if token, err := input.Token(); err != nil || token != json.Delim('{') {
		return nil, errWindowsRelayInstalledPlan
	}
	fields := make(map[string]json.RawMessage)
	for input.More() {
		token, err := input.Token()
		key, valid := token.(string)
		if err != nil || !valid || fields[key] != nil {
			return nil, errWindowsRelayInstalledPlan
		}
		var value json.RawMessage
		if err := input.Decode(&value); err != nil {
			return nil, errWindowsRelayInstalledPlan
		}
		fields[key] = value
	}
	if token, err := input.Token(); err != nil || token != json.Delim('}') {
		return nil, errWindowsRelayInstalledPlan
	}
	if _, err := input.Token(); err != io.EOF {
		return nil, errWindowsRelayInstalledPlan
	}
	return fields, nil
}

func windowsRelayPlanString(field json.RawMessage, destination *string) bool {
	return len(field) > 1 && field[0] == '"' && json.Unmarshal(field, destination) == nil
}

func pinWindowsRelayPlanFile(path string, authorize func(windows.Handle) bool) (*os.File, windowsRelayLaunchDirectories, error) {
	return pinWindowsRelayPlanFileWithControlShare(path, authorize, false)
}

// Host writes hold a write-capable handle to the protected control directory.
// Their own read-only policy checks share writes on that directory only; the
// file remains pinned without write or delete sharing and is still verified.
func pinWindowsRelayPlanFileWithControlShare(path string, authorize func(windows.Handle) bool,
	controlWriteShare bool) (*os.File, windowsRelayLaunchDirectories, error) {
	parents, err := pinWindowsRelayLaunchDirectoriesWithControlWriteShare(filepath.Dir(path), controlWriteShare)
	if err != nil {
		return nil, nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		parents.close()
		return nil, nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	var filesystem [16]uint16
	kind, kindErr := windows.GetFileType(handle)
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact || kindErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" || !authorize(handle) {
		windows.CloseHandle(handle)
		parents.close()
		return nil, nil, errWindowsRelayInstalledPlan
	}
	return os.NewFile(uintptr(handle), path), parents, nil
}

func readWindowsRelayPlanFile(path string, limit int64, authorize func(windows.Handle) bool) ([]byte, error) {
	return readWindowsRelayPlanFileWithControlShare(path, limit, authorize, false)
}

func readWindowsRelayPlanFileWithControlShare(path string, limit int64,
	authorize func(windows.Handle) bool, controlWriteShare bool) ([]byte, error) {
	file, parents, err := pinWindowsRelayPlanFileWithControlShare(path, authorize, controlWriteShare)
	if err != nil {
		return nil, err
	}
	defer parents.close()
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, errors.Join(errWindowsRelayInstalledPlan, err)
	}
	return body, nil
}
