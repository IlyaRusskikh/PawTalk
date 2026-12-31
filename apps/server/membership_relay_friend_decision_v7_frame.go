package main

import "strconv"

// F7 edges have their own signed domain. An F6 edge may be a typed historical
// predecessor; it is never reinterpreted or verified by this v7 frame.
func relayFriendDecisionV7Frame(kind string, predecessorProtocol int,
	fields ...string) ([]byte, error) {
	if (kind == "genesis" && predecessorProtocol != 0) ||
		(kind != "genesis" && predecessorProtocol != 6 && predecessorProtocol != 7) {
		return nil, errRelaySessionDenied
	}
	switch kind {
	case "genesis", "transfer", "confirm", "close", "accept":
		return signatureFrame(append([]string{"pawtalk-friends-preaccept-decision-v2",
			kind, "2", "7", strconv.Itoa(predecessorProtocol)}, fields...)...)
	default:
		return nil, errRelaySessionDenied
	}
}

func relayFriendDecisionV7AckFrame(predecessorProtocol int,
	fields ...string) ([]byte, error) {
	if predecessorProtocol != 6 && predecessorProtocol != 7 {
		return nil, errRelaySessionDenied
	}
	return signatureFrame(append([]string{"pawtalk-friends-preaccept-decision-ack-v2",
		"2", "7", strconv.Itoa(predecessorProtocol)}, fields...)...)
}
