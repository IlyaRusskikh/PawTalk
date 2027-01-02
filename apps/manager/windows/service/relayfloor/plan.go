// Package relayfloor plans exact Windows Host floor transitions. It does not
// authorize an operation or write F: the native caller must independently
// verify the live Server, payload isolation, and the Host cutover boundary.
package relayfloor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

var ErrDenied = errors.New("relay host floor transition denied")

var projectPattern = regexp.MustCompile(`^pawtalk-[0-9a-f]{12}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

const MaxRaw = 4096
const maxSafeRevision = 1<<53 - 1

type Head struct {
	Revision  uint64 `json:"revision"`
	Operation string `json:"operation"`
	Digest    string `json:"digest"`
}

type Reset struct {
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
	Head       Head   `json:"head"`
	Phase      string `json:"phase"`
}

type Authority struct {
	RelayID          string `json:"relayId"`
	Generation       string `json:"generation"`
	Committed        Head   `json:"committed"`
	Pending          *Head  `json:"pending"`
	GenesisAvailable *bool  `json:"genesisAvailable,omitempty"`
	Quarantined      *bool  `json:"quarantined,omitempty"`
	Reset            *Reset `json:"reset,omitempty"`
}

type Floor struct {
	Schema          int       `json:"schema"`
	Project         string    `json:"project"`
	MinimumProtocol int       `json:"minimumProtocol"`
	Authority       Authority `json:"authority"`
}

type Kind string

const (
	Prepare        Kind = "PREPARE"
	Finalize       Kind = "FINALIZE"
	SpendGenesis   Kind = "SPEND_GENESIS"
	Quarantine     Kind = "QUARANTINE"
	StageReset     Kind = "STAGE_RESET"
	AuthorizeReset Kind = "AUTHORIZE_RESET"
	CommitReset    Kind = "COMMIT_RESET"
	// AdvanceProtocol finalizes an already prepared Host successor only after
	// the stopped Server has durably committed that exact successor.
	AdvanceProtocol Kind = "ADVANCE_PROTOCOL"
)

// Command carries exact predicates, never a caller-supplied successor F. For
// reset, Head is the initial head of the new generation; for prepare/finalize
// it is the observed committed predecessor. Successor is the proposed head.
type Command struct {
	Kind           Kind
	Project        string
	RelayID        string
	Generation     string
	Head           Head
	Successor      Head
	NewRelayID     string
	NewGeneration  string
	TargetProtocol int `json:"targetProtocol,omitempty"`
}

func validHead(head Head) bool {
	return head.Revision > 0 && head.Revision <= maxSafeRevision &&
		digestPattern.MatchString(head.Operation) && digestPattern.MatchString(head.Digest)
}

func validSuccessor(before, after Head) bool {
	return validHead(before) && validHead(after) && before.Revision < maxSafeRevision &&
		after.Revision == before.Revision+1 && after.Operation != before.Operation
}

func strictObject(raw []byte, expected map[string]bool) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) == 0 {
		return ErrDenied
	}
	for field := range fields {
		if _, ok := expected[field]; !ok {
			return ErrDenied
		}
	}
	for field, required := range expected {
		if required && len(fields[field]) == 0 {
			return ErrDenied
		}
	}
	return nil
}

// rejectDuplicates walks all nested objects because encoding/json otherwise
// silently accepts duplicated security fields.
func rejectDuplicates(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return ErrDenied
		}
		open, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch open {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				name, valid := key.(string)
				if err != nil || !valid || seen[name] {
					return ErrDenied
				}
				seen[name] = true
				if walk() != nil {
					return ErrDenied
				}
			}
		case '[':
			for decoder.More() {
				if walk() != nil {
					return ErrDenied
				}
			}
		default:
			return ErrDenied
		}
		end, err := decoder.Token()
		if err != nil || (open == '{' && end != json.Delim('}')) || (open == '[' && end != json.Delim(']')) {
			return ErrDenied
		}
		return nil
	}
	if walk() != nil {
		return ErrDenied
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrDenied
	}
	return nil
}

func Decode(raw []byte) (Floor, error) {
	var floor Floor
	if len(raw) == 0 || len(raw) > MaxRaw || rejectDuplicates(raw) != nil ||
		strictObject(raw, map[string]bool{"schema": true, "project": true, "minimumProtocol": true, "authority": true}) != nil {
		return floor, ErrDenied
	}
	var top map[string]json.RawMessage
	_ = json.Unmarshal(raw, &top)
	if strictObject(top["authority"], map[string]bool{
		"relayId": true, "generation": true, "committed": true, "pending": true,
		"genesisAvailable": false, "quarantined": false, "reset": false}) != nil {
		return floor, ErrDenied
	}
	var authority map[string]json.RawMessage
	_ = json.Unmarshal(top["authority"], &authority)
	for _, field := range []string{"genesisAvailable", "quarantined", "reset"} {
		if value, present := authority[field]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return floor, ErrDenied
		}
	}
	if strictObject(authority["committed"], map[string]bool{"revision": true, "operation": true, "digest": true}) != nil {
		return floor, ErrDenied
	}
	if !bytes.Equal(bytes.TrimSpace(authority["pending"]), []byte("null")) &&
		strictObject(authority["pending"], map[string]bool{"revision": true, "operation": true, "digest": true}) != nil {
		return floor, ErrDenied
	}
	if rawReset, ok := authority["reset"]; ok {
		if strictObject(rawReset, map[string]bool{"relayId": true, "generation": true, "head": true, "phase": true}) != nil {
			return floor, ErrDenied
		}
		var reset map[string]json.RawMessage
		_ = json.Unmarshal(rawReset, &reset)
		if strictObject(reset["head"], map[string]bool{"revision": true, "operation": true, "digest": true}) != nil {
			return floor, ErrDenied
		}
	}
	if json.Unmarshal(raw, &floor) != nil || floor.Schema != 2 || !projectPattern.MatchString(floor.Project) ||
		floor.MinimumProtocol < 1 || floor.MinimumProtocol > 65535 ||
		!digestPattern.MatchString(floor.Authority.RelayID) || !digestPattern.MatchString(floor.Authority.Generation) ||
		!validHead(floor.Authority.Committed) {
		return Floor{}, ErrDenied
	}
	if a := floor.Authority; (a.Pending != nil && !validSuccessor(a.Committed, *a.Pending)) ||
		(a.GenesisAvailable != nil && (!*a.GenesisAvailable || a.Committed.Revision != 1 || a.Pending != nil)) ||
		(a.Quarantined != nil && !*a.Quarantined) ||
		(a.Reset != nil && (a.Quarantined == nil || !*a.Quarantined || !digestPattern.MatchString(a.Reset.RelayID) ||
			!digestPattern.MatchString(a.Reset.Generation) || a.Reset.Generation == a.Generation ||
			!validHead(a.Reset.Head) || a.Reset.Head.Revision != 1 ||
			(a.Reset.Phase != "ready" && a.Reset.Phase != "issued"))) {
		return Floor{}, ErrDenied
	}
	return floor, nil
}

func Plan(raw []byte, command Command) ([]byte, error) {
	floor, err := Decode(raw)
	if err != nil || command.Project != floor.Project || command.RelayID != floor.Authority.RelayID ||
		command.Generation != floor.Authority.Generation || !validHead(command.Head) {
		return nil, ErrDenied
	}
	a := &floor.Authority
	if command.Kind != AdvanceProtocol && command.TargetProtocol != 0 {
		return nil, ErrDenied
	}
	if command.Kind != StageReset && command.Kind != AuthorizeReset && command.Kind != CommitReset &&
		(command.NewRelayID != "" || command.NewGeneration != "") {
		return nil, ErrDenied
	}
	if (command.Kind == SpendGenesis || command.Kind == Quarantine) && command.Successor != (Head{}) {
		return nil, ErrDenied
	}
	switch command.Kind {
	case Prepare:
		if a.Quarantined != nil || a.Reset != nil || a.GenesisAvailable != nil || a.Pending != nil ||
			a.Committed != command.Head || !validSuccessor(command.Head, command.Successor) {
			return nil, ErrDenied
		}
		a.Pending = &command.Successor
	case Finalize:
		if a.Quarantined != nil || a.Reset != nil || a.GenesisAvailable != nil || a.Pending == nil ||
			a.Committed != command.Head || *a.Pending != command.Successor {
			return nil, ErrDenied
		}
		a.Committed, a.Pending = command.Successor, nil
	case AdvanceProtocol:
		if (floor.MinimumProtocol != 3 && floor.MinimumProtocol != 4 &&
			floor.MinimumProtocol != 5 && floor.MinimumProtocol != 6 && floor.MinimumProtocol != 7) ||
			command.TargetProtocol != floor.MinimumProtocol+1 ||
			a.Quarantined != nil || a.Reset != nil || a.GenesisAvailable != nil ||
			a.Pending == nil || a.Committed != command.Head || *a.Pending != command.Successor ||
			!validSuccessor(command.Head, command.Successor) {
			return nil, ErrDenied
		}
		a.Committed, a.Pending = command.Successor, nil
		floor.MinimumProtocol = command.TargetProtocol
	case SpendGenesis:
		if a.GenesisAvailable == nil || !*a.GenesisAvailable || a.Quarantined != nil || a.Pending != nil ||
			a.Committed != command.Head {
			return nil, ErrDenied
		}
		a.GenesisAvailable = nil
	case Quarantine:
		if a.Committed != command.Head {
			return nil, ErrDenied
		}
		if a.Quarantined != nil && a.Reset == nil {
			return nil, ErrDenied
		}
		trueValue := true
		a.Quarantined, a.Reset = &trueValue, nil
	case StageReset:
		if a.Quarantined == nil || !*a.Quarantined || a.Reset != nil || a.Committed != command.Head ||
			!digestPattern.MatchString(command.NewRelayID) || !digestPattern.MatchString(command.NewGeneration) ||
			command.NewGeneration == a.Generation || !validHead(command.Successor) || command.Successor.Revision != 1 {
			return nil, ErrDenied
		}
		a.Reset = &Reset{RelayID: command.NewRelayID, Generation: command.NewGeneration, Head: command.Successor, Phase: "ready"}
	case AuthorizeReset:
		if a.Quarantined == nil || a.Reset == nil || a.Reset.Phase != "ready" ||
			a.Committed != command.Head || a.Reset.RelayID != command.NewRelayID ||
			a.Reset.Generation != command.NewGeneration || a.Reset.Head != command.Successor {
			return nil, ErrDenied
		}
		a.Reset.Phase = "issued"
	case CommitReset:
		if a.Quarantined == nil || a.Reset == nil || a.Reset.Phase != "issued" ||
			a.Committed != command.Head || a.Reset.RelayID != command.NewRelayID ||
			a.Reset.Generation != command.NewGeneration || a.Reset.Head != command.Successor {
			return nil, ErrDenied
		}
		floor.Authority = Authority{RelayID: command.NewRelayID, Generation: command.NewGeneration, Committed: command.Successor}
	default:
		return nil, ErrDenied
	}
	output, err := json.Marshal(floor)
	if err != nil || len(output)+1 > MaxRaw {
		return nil, ErrDenied
	}
	return append(output, '\n'), nil
}
