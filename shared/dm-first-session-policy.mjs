// This policy applies only to new device-pair sessions. The trusted adapter
// verifies the roster, route and endpoint-signed key classification. A relay's
// assertion about a bundle is insufficient to set verified.
export function firstDMDeviceSessionStatus({ deviceAuthorized, bundle }) {
  if (deviceAuthorized !== true) return 'device-not-authorized';
  if (bundle === null) return 'waiting-recipient-key';
  if (bundle?.verified !== true) return 'unverified-bundle';

  const { classicKey, postQuantumKey } = bundle;
  if (classicKey === 'one-time' && postQuantumKey === 'one-time') return 'ready';
  if ((classicKey === 'one-time' || classicKey === 'absent')
    && (postQuantumKey === 'one-time' || postQuantumKey === 'last-resort' || postQuantumKey === 'absent')) {
    return 'waiting-recipient-key';
  }
  return 'unverified-bundle';
}
