package main

// Protocol 7's signed Host observation is read-only. Mutating a decision also
// requires the separately qualified F7 transport, historical-holder route,
// and Client chain. The stock launch never sets this flag.
func (mailbox relayDeviceMailbox) friendDecisionMutationAllowed() bool {
	if mailbox.gate == nil {
		return false
	}
	switch mailbox.gate.authority.protocol {
	case 5, 6:
		return true
	case 7:
		return mailbox.friendDecisionV7Qualified && mailbox.friendDecisionHostObservationEnabled()
	default:
		return false
	}
}
