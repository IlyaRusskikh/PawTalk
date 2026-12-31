package main

// F5 has an existing legacy frame without the explicit proof version. F6
// uses the Client's complete signed field set. Never try both frames for one
// installed protocol: a downgrade must remain an authentication failure.
func relayFriendDecisionSignatureFrame(protocol int, kind string, fields ...string) ([]byte, error) {
	if protocol != 5 && protocol != 6 {
		return nil, errRelaySessionDenied
	}
	parts := []string{"pawtalk-friends-preaccept-decision-v1", kind}
	if protocol == 6 {
		parts = append(parts, "1")
	}
	return signatureFrame(append(parts, fields...)...)
}
