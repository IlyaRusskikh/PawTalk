const switchDelayMs = 15_000;
const minimumRttImprovementMs = 35;
const minimumRttImprovementRatio = 0.2;

const recipientRank = new Map([['reachable', 2], ['unconfirmed', 1], ['unreachable', 0]]);
const queueRank = new Map([['ready', 2], ['limited', 1], ['unconfirmed', 0]]);
const deliveryRank = new Map([['reliable', 2], ['unconfirmed', 1], ['unreliable', 0]]);

function routeQuality(route) {
  return [
    route.health === 'healthy' ? 1 : 0,
    recipientRank.get(route.recipient) ?? 1,
    queueRank.get(route.queue) ?? 0,
    route.storage === 'persistent' ? 1 : 0,
    deliveryRank.get(route.delivery) ?? 1,
  ];
}

function compareQuality(left, right) {
  const leftQuality = routeQuality(left);
  const rightQuality = routeQuality(right);
  for (let index = 0; index < leftQuality.length; index++) {
    const difference = rightQuality[index] - leftQuality[index];
    if (difference !== 0) return difference;
  }
  return 0;
}

function relayRtt(route) {
  return Number.isFinite(route.rttMs) && route.rttMs >= 0 ? route.rttMs : Infinity;
}

function compareRoutes(left, right) {
  const quality = compareQuality(left, right);
  if (quality !== 0) return quality;

  const leftRtt = relayRtt(left);
  const rightRtt = relayRtt(right);
  if (leftRtt !== rightRtt) return leftRtt < rightRtt ? -1 : 1;
  return Number(left.id > right.id) - Number(left.id < right.id);
}

function isMateriallyBetter(challenger, current) {
  const quality = compareQuality(challenger, current);
  if (quality !== 0) return quality < 0;

  const currentRtt = relayRtt(current);
  const challengerRtt = relayRtt(challenger);
  if (!Number.isFinite(currentRtt) || !Number.isFinite(challengerRtt)) return false;
  const improvement = currentRtt - challengerRtt;
  return improvement >= minimumRttImprovementMs
    && improvement >= currentRtt * minimumRttImprovementRatio;
}

// The caller supplies already verified local facts and reauthorizes at send time.
// This policy ranks only routes for new writes. It performs no network I/O.
export function selectDMRoute({ routes, deniedIds = [], preferredId, previous, nowMs }) {
  if (!Number.isFinite(nowMs) || nowMs < 0) throw new RangeError('Invalid monotonic time');

  const denied = new Set(deniedIds);
  const distinct = new Map();
  for (const route of routes) {
    if (typeof route.id !== 'string' || route.id.length === 0) continue;
    // Conflicting snapshots for the same relay must not retain a stale grant.
    distinct.set(route.id, distinct.has(route.id) ? null : route);
  }
  const eligible = [...distinct.values()].filter(route =>
    route && !denied.has(route.id)
    && route.compatible === true && route.identityVerified === true
    && route.authorized === true
    && (route.health === 'healthy' || route.health === 'degraded')
    && route.queue !== 'full'
  ).sort(compareRoutes);

  const current = eligible.find(route => route.id === previous?.selectedId);
  const preferred = eligible.find(route => route.id === preferredId);
  const best = eligible[0];

  let selected = preferred ?? current ?? best;
  let challengerId = null;
  let challengerSinceMs = null;
  if (!preferred && current && best !== current && isMateriallyBetter(best, current)) {
    if (current.health === 'degraded' && best.health === 'healthy') {
      selected = best;
    } else {
      const previousSince = previous.challengerSinceMs;
      const continuing = previous.challengerId === best.id
        && Number.isFinite(previousSince) && previousSince >= 0 && previousSince <= nowMs;
      const since = continuing ? previousSince : nowMs;
      if (nowMs - since >= switchDelayMs) {
        selected = best;
      } else {
        challengerId = best.id;
        challengerSinceMs = since;
      }
    }
  }

  return {
    selectedId: selected?.id ?? null,
    backupId: eligible.find(route => route !== selected)?.id ?? null,
    challengerId,
    challengerSinceMs,
  };
}
