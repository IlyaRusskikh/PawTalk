export type RelayGuidanceInput = {
  hostState?: 'not-installed' | 'not-configured' | 'unavailable' | 'quarantined' | 'transition' | 'checkpoint';
  request: 'idle' | 'reading' | 'ready' | 'failed';
  health?: 'healthy' | 'degraded' | 'quarantined' | 'unknown';
  desiredMode?: string;
  appliedMode?: string | null;
  resetState: 'idle' | 'reviewing' | 'running' | 'completed' | 'pending' | 'unavailable';
};

// Even if an earlier runtime observation is still within its lifetime, a failed
// refresh cannot confirm that Relay remains running or needs no operator action.
export function relayGuidanceDetails(input: RelayGuidanceInput) {
  const {hostState, request, health, desiredMode, appliedMode, resetState} = input;
  if (request === 'idle' || request === 'reading') return {
    participation: 'relayParticipationRecommended', system: 'relaySystemChecking', expected: 'relayExpectedCheck',
  };
  if (hostState === 'quarantined' || hostState === 'checkpoint' && health === 'quarantined') return {
    participation: 'relayParticipationRequired', system: 'relaySystemQuarantined',
    expected: resetState === 'pending' || resetState === 'unavailable' ? 'relayExpectedUnknownReset' : 'relayExpectedQuarantine',
  };
  if (request !== 'ready') return {
    participation: 'relayParticipationRecommended', system: 'relaySystemUnconfirmed', expected: 'relayExpectedCheck',
  };
  if (hostState === 'not-installed' || hostState === 'not-configured') return {
    participation: 'relayParticipationRequired', system: 'relaySystemNoHost', expected: 'relayExpectedSetup',
  };
  if (resetState === 'pending' || resetState === 'unavailable') return {
    participation: 'relayParticipationRequired', system: 'relaySystemUnconfirmed', expected: 'relayExpectedUnknownReset',
  };
  if (hostState === 'transition') return {
    participation: 'relayParticipationRecommended', system: 'relaySystemTransition', expected: 'relayExpectedCheck',
  };
  if (hostState === 'checkpoint' && health === 'healthy' && desiredMode === appliedMode &&
      (appliedMode === 'running' || appliedMode === 'paused-ingress')) return {
    participation: appliedMode === 'running' ? 'relayParticipationNone' : 'relayParticipationRecommended',
    system: appliedMode === 'running' ? 'relaySystemRunning' : 'relaySystemPaused',
    expected: 'relayExpectedReceipts',
  };
  return {
    participation: 'relayParticipationRecommended', system: 'relaySystemUnconfirmed', expected: 'relayExpectedCheck',
  };
}
