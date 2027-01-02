package relayfloor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const project = "pawtalk-123456789abc"

func hex(char string) string { return strings.Repeat(char, 64) }

func fixture() ([]byte, Command) {
	before := Head{1, hex("a"), hex("b")}
	after := Head{2, hex("c"), hex("d")}
	floor := Floor{Schema: 2, Project: project, MinimumProtocol: 2,
		Authority: Authority{RelayID: hex("e"), Generation: hex("f"), Committed: before}}
	raw, _ := json.Marshal(floor)
	return raw, Command{Project: project, RelayID: hex("e"), Generation: hex("f"), Head: before, Successor: after}
}

func mustPlan(t *testing.T, raw []byte, command Command) []byte {
	t.Helper()
	after, err := Plan(raw, command)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(after, []byte("\n")) {
		t.Fatal("missing complete F frame")
	}
	if _, err := Decode(after); err != nil {
		t.Fatal(err)
	}
	return after
}

func denied(t *testing.T, raw []byte, command Command) {
	t.Helper()
	if after, err := Plan(raw, command); err == nil || after != nil {
		t.Fatal("accepted invalid transition")
	}
}

func TestPrepareFinalizeExactLifecycle(t *testing.T) {
	raw, cmd := fixture()
	cmd.Kind = Prepare
	prepared := mustPlan(t, raw, cmd)
	denied(t, prepared, cmd)
	wrong := cmd
	wrong.Head.Digest = hex("0")
	denied(t, raw, wrong)
	wrong = cmd
	wrong.Successor.Revision = 3
	denied(t, raw, wrong)
	wrong = cmd
	wrong.Successor.Operation = cmd.Head.Operation
	denied(t, raw, wrong)
	cmd.Kind = Finalize
	denied(t, raw, cmd)
	committed := mustPlan(t, prepared, cmd)
	denied(t, committed, cmd)
	state, _ := Decode(committed)
	if state.Authority.Pending != nil || state.Authority.Committed != cmd.Successor {
		t.Fatal("wrong final F")
	}
}

func TestStoppedProtocolAdvanceRequiresPreparedExactHead(t *testing.T) {
	raw, cmd := fixture()
	state, _ := Decode(raw)
	state.MinimumProtocol = 3
	raw, _ = json.Marshal(state)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 4
	denied(t, raw, cmd) // No Host PREPARE: a later Server commit is ambiguous.
	cmd.Kind = Prepare
	cmd.TargetProtocol = 0
	prepared := mustPlan(t, raw, cmd)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 4
	wrong := cmd
	wrong.TargetProtocol = 5
	denied(t, prepared, wrong)
	wrong = cmd
	wrong.Successor.Digest = hex("0")
	denied(t, prepared, wrong)
	wrong = cmd
	wrong.Head.Revision++
	denied(t, prepared, wrong)
	advanced := mustPlan(t, prepared, cmd)
	state, _ = Decode(advanced)
	if state.MinimumProtocol != 4 || state.Authority.Committed != cmd.Successor || state.Authority.Pending != nil {
		t.Fatal("v4 did not carry the exact committed successor")
	}
	denied(t, advanced, cmd)
	cmd.Kind = Prepare
	cmd.TargetProtocol = 0
	cmd.Head, cmd.Successor = state.Authority.Committed,
		Head{Revision: 3, Operation: hex("1"), Digest: hex("2")}
	prepared = mustPlan(t, advanced, cmd)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 5
	advanced = mustPlan(t, prepared, cmd)
	state, _ = Decode(advanced)
	if state.MinimumProtocol != 5 || state.Authority.Committed != cmd.Successor || state.Authority.Pending != nil {
		t.Fatal("v5 did not carry the exact committed successor")
	}
	cmd.Kind = Prepare
	cmd.TargetProtocol = 0
	cmd.Head, cmd.Successor = state.Authority.Committed,
		Head{Revision: 4, Operation: hex("3"), Digest: hex("4")}
	prepared = mustPlan(t, advanced, cmd)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 6
	advanced = mustPlan(t, prepared, cmd)
	state, _ = Decode(advanced)
	if state.MinimumProtocol != 6 || state.Authority.Committed != cmd.Successor || state.Authority.Pending != nil {
		t.Fatal("v6 did not carry the exact committed successor")
	}
	cmd.Kind = Prepare
	cmd.TargetProtocol = 0
	cmd.Head, cmd.Successor = state.Authority.Committed,
		Head{Revision: 5, Operation: hex("5"), Digest: hex("6")}
	prepared = mustPlan(t, advanced, cmd)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 7
	denied(t, advanced, cmd) // No Host PREPARE.
	advanced = mustPlan(t, prepared, cmd)
	state, _ = Decode(advanced)
	if state.MinimumProtocol != 7 || state.Authority.Committed != cmd.Successor || state.Authority.Pending != nil {
		t.Fatal("v7 did not carry the exact committed successor")
	}
	denied(t, advanced, cmd)
	cmd.Kind = Prepare
	cmd.TargetProtocol = 5
	denied(t, advanced, cmd)
	cmd.TargetProtocol = 0
	cmd.Head, cmd.Successor = state.Authority.Committed,
		Head{Revision: 6, Operation: hex("7"), Digest: hex("8")}
	prepared = mustPlan(t, advanced, cmd)
	cmd.Kind = AdvanceProtocol
	cmd.TargetProtocol = 8
	denied(t, advanced, cmd)
	advanced = mustPlan(t, prepared, cmd)
	state, _ = Decode(advanced)
	if state.MinimumProtocol != 8 || state.Authority.Committed != cmd.Successor || state.Authority.Pending != nil {
		t.Fatal("v8 did not carry the exact committed successor")
	}
	denied(t, advanced, cmd)
	encoded, _ := json.Marshal(Command{Kind: Finalize})
	if bytes.Contains(encoded, []byte("targetProtocol")) {
		t.Fatal("new optional field changed old lineage commands")
	}
}

func TestGenesisQuarantineAndResetPhases(t *testing.T) {
	raw, cmd := fixture()
	state, _ := Decode(raw)
	trueValue := true
	state.Authority.GenesisAvailable = &trueValue
	raw, _ = json.Marshal(state)
	cmd.Kind = Prepare
	denied(t, raw, cmd)
	cmd.Kind = SpendGenesis
	cmd.Successor = Head{}
	spent := mustPlan(t, raw, cmd)
	denied(t, spent, cmd)
	cmd.Kind = Quarantine
	quarantined := mustPlan(t, spent, cmd)
	cmd.Kind = Prepare
	denied(t, quarantined, cmd)
	cmd.Kind = StageReset
	cmd.NewRelayID, cmd.NewGeneration = hex("1"), hex("2")
	cmd.Successor = Head{1, hex("3"), hex("4")}
	staged := mustPlan(t, quarantined, cmd)
	denied(t, staged, cmd)
	cmd.Kind = AuthorizeReset
	issued := mustPlan(t, staged, cmd)
	denied(t, issued, cmd)
	cmd.Kind = CommitReset
	committed := mustPlan(t, issued, cmd)
	denied(t, committed, cmd)
	result, _ := Decode(committed)
	if result.Authority.RelayID != cmd.NewRelayID || result.Authority.Generation != cmd.NewGeneration ||
		result.Authority.Committed != cmd.Successor || result.Authority.Pending != nil || result.Authority.Reset != nil ||
		result.Authority.Quarantined != nil {
		t.Fatal("old generation survived reset")
	}
}

func TestDecodeRejectsAmbiguousAndMalformedFullF(t *testing.T) {
	raw, cmd := fixture()
	for name, mutated := range map[string][]byte{
		"duplicate top":       bytes.Replace(raw, []byte(`"schema":2`), []byte(`"schema":2,"schema":2`), 1),
		"duplicate nested":    bytes.Replace(raw, []byte(`"pending":null`), []byte(`"pending":null,"pending":null`), 1),
		"unknown field":       bytes.Replace(raw, []byte(`"pending":null`), []byte(`"pending":null,"unknown":true`), 1),
		"null quarantine":     bytes.Replace(raw, []byte(`"pending":null`), []byte(`"pending":null,"quarantined":null`), 1),
		"false quarantine":    bytes.Replace(raw, []byte(`"pending":null`), []byte(`"pending":null,"quarantined":false`), 1),
		"trailing object":     append(append([]byte{}, raw...), []byte(`{}`)...),
		"nonadjacent pending": bytes.Replace(raw, []byte(`"pending":null`), []byte(`"pending":{"revision":3,"operation":"`+hex("1")+`","digest":"`+hex("2")+`"}`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(mutated); err == nil {
				t.Fatal("accepted invalid F")
			}
			cmd.Kind = Quarantine
			denied(t, mutated, cmd)
		})
	}
	cmd.Kind = Quarantine
	cmd.Successor = Head{}
	denied(t, bytes.Replace(raw, []byte(project), []byte("pawtalk-aaaaaaaaaaaa"), 1), cmd)
}

func TestCommandScopeAndResetCannotBeRebound(t *testing.T) {
	raw, cmd := fixture()
	cmd.Kind = Quarantine
	cmd.Successor = Head{}
	for _, mutate := range []func(*Command){
		func(c *Command) { c.Project = "pawtalk-aaaaaaaaaaaa" },
		func(c *Command) { c.RelayID = hex("1") },
		func(c *Command) { c.Generation = hex("1") },
		func(c *Command) { c.Head.Operation = hex("1") },
	} {
		copy := cmd
		mutate(&copy)
		denied(t, raw, copy)
	}
	quarantined := mustPlan(t, raw, cmd)
	cmd.Kind = StageReset
	cmd.NewRelayID = hex("1")
	cmd.NewGeneration = cmd.Generation
	cmd.Successor = Head{1, hex("2"), hex("3")}
	denied(t, quarantined, cmd)
	cmd.NewGeneration = hex("4")
	staged := mustPlan(t, quarantined, cmd)
	cmd.Kind = AuthorizeReset
	wrong := cmd
	wrong.Successor.Digest = hex("5")
	denied(t, staged, wrong)
	issued := mustPlan(t, staged, cmd)
	cmd.Kind = CommitReset
	wrong = cmd
	wrong.NewRelayID = hex("5")
	denied(t, issued, wrong)
}
