//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsCommunityGuardLiveSampleRequiresExactRuntimeAndHead(t *testing.T) {
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := windowsCommunityDisclosureHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	binding := windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID, Generation: scope.GenerationID, RuntimeID: strings.Repeat("7", 32)}
	record := windowsCommunityDisclosureRecord{Phase: "clean", Scope: scope, RuntimeID: binding.RuntimeID, Committed: &head}
	sample := struct {
		Scope     windowsCommunityDisclosureScope `json:"scope"`
		Head      windowsCommunityDisclosureHead  `json:"head"`
		RuntimeID string                          `json:"runtimeId"`
		Instance  string                          `json:"instance"`
	}{scope, head, binding.RuntimeID, strings.Repeat("8", 64)}
	encode := func() []byte {
		raw, _ := json.Marshal(struct {
			Binding      windowsRelayWorkerBinding `json:"binding"`
			StateBinding string                    `json:"stateBinding"`
			Head         any                       `json:"head"`
			Sample       any                       `json:"sample"`
		}{binding, strings.Repeat("b", 64), map[string]any{"revision": 1, "operation": strings.Repeat("c", 64), "digest": strings.Repeat("d", 64)}, sample})
		return raw
	}
	if got := windowsCommunityGuardLiveInstance(encode(), record, binding); got != sample.Instance {
		t.Fatal("current guard sample rejected")
	}
	unknown := append([]byte(nil), encode()...)
	unknown = append(unknown[:len(unknown)-1], []byte(`,"unknown":true}`)...)
	if windowsCommunityGuardLiveInstance(unknown, record, binding) != "" {
		t.Fatal("unknown status field accepted")
	}
	sample.RuntimeID = strings.Repeat("9", 32)
	if got := windowsCommunityGuardLiveInstance(encode(), record, binding); got != "" {
		t.Fatal("foreign runtime accepted")
	}
	sample.RuntimeID = binding.RuntimeID
	sample.Head.Sequence++
	if got := windowsCommunityGuardLiveInstance(encode(), record, binding); got != "" {
		t.Fatal("stale head accepted")
	}
	sample.Head = head
	binding.RuntimeID = strings.Repeat("a", 32)
	if got := windowsCommunityGuardLiveInstance(encode(), record, binding); got != "" {
		t.Fatal("process replacement accepted")
	}
}
