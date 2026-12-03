'use strict';

const publicStatuses = new Set(['available', 'away', 'dnd', 'offline']);
const positive = value => Number.isSafeInteger(value) && value > 0;
const bodyFields = ['sequence', 'observedAtMs', 'expiresAtMs', 'status'];
const invalid = () => Object.assign(new Error('Invalid Friends presence envelope'), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });
const unavailable = Object.freeze({ status: 'unavailable' });

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readDMPresenceBody(body) {
  const hasActivity = body != null && Object.hasOwn(body, 'lastActivityAtMs');
  if (!exact(body, hasActivity ? [...bodyFields, 'lastActivityAtMs'] : bodyFields)) throw invalid();
  const { sequence, observedAtMs, expiresAtMs, status, lastActivityAtMs } = body;
  if (![sequence, observedAtMs, expiresAtMs].every(positive) || expiresAtMs <= observedAtMs ||
      !publicStatuses.has(status) || (hasActivity && (!positive(lastActivityAtMs) || lastActivityAtMs > observedAtMs))) throw invalid();
  return { sequence, observedAtMs, expiresAtMs, status, ...(hasActivity && { lastActivityAtMs }) };
}

// Shared projection for already qualified, distinct device observations. The
// caller supplies the complete eligible roster size, including missing reports.
function aggregateDMPresence(fresh, eligibleCount, now, maxActivityAgeMs) {
  const status = fresh.some(body => body.status === 'dnd') ? 'dnd'
    : fresh.some(body => body.status === 'available') ? 'available'
      : fresh.some(body => body.status === 'away') ? 'away'
        : fresh.length > 0 && fresh.length === eligibleCount && fresh.every(body => body.status === 'offline') ? 'offline' : 'unavailable';
  if (status === 'unavailable') return unavailable;
  const recentActivity = fresh.filter(body => body.lastActivityAtMs <= now && now - body.lastActivityAtMs <= maxActivityAgeMs);
  const lastActivityAtMs = Math.max(0, ...recentActivity.map(body => body.lastActivityAtMs));
  return { status, ...(lastActivityAtMs && { lastActivityAtMs }) };
}

module.exports = { aggregateDMPresence, readDMPresenceBody };
