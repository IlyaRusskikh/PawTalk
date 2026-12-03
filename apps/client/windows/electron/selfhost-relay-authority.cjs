const { execFile } = require('node:child_process');
const { createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');
const { signatureFrame } = require('../../../../shared/membership.cjs');

const runFile = promisify(execFile);
const bindingFields = ['project', 'relayId', 'generation', 'runtimeId'];
const requestFields = [...bindingFields, 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'];
const headFields = ['revision', 'operation', 'digest'];
const requestDomains = { genesis: 'genesis', observe: 'observation', transition: 'transition' };
const maxClockLeadMs = 20;
const hexID = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const randomID = bytes => randomBytes(bytes).toString('hex');
const positiveInt = value => Number.isSafeInteger(value) && value > 0;
const fieldsMatch = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const validHead = value => fieldsMatch(value, headFields) && positiveInt(value.revision) && hexID(value.operation) && hexID(value.digest);
const sameHead = (left, right) => !!left && !!right && headFields.every(field => left[field] === right[field]);
const headParts = head => [String(head.revision), head.operation, head.digest];

async function planGenesis(api, binding, operation) {
  const { stdout } = await runFile(api, ['serve', 'relay-genesis-plan', binding.relayId, binding.generation, operation],
    { windowsHide: true, timeout: 5000, maxBuffer: 1024 });
  return JSON.parse(stdout);
}

async function prepareRoomRelayAuthority(api, { plan = planGenesis, clock = Date.now } = {}) {
  const binding = Object.freeze({ project: `pawtalk-${randomID(6)}`, relayId: randomID(32),
    generation: randomID(32), runtimeId: randomID(16) });
  const genesis = randomID(32);
  const initial = await plan(api, binding, genesis);
  if (!validHead(initial) || initial.revision !== 1 || initial.operation !== genesis) {
    throw new Error('Invalid temporary Relay authority plan');
  }
  const secret = randomBytes(32);
  const mac = (domain, fields) => createHmac('sha256', secret).update(signatureFrame(domain, ...fields)).digest();
  let committed = Object.freeze({ ...initial });
  let pending;
  let previous;
  let available = true;
  let closed = false;
  return {
    configuration() {
      if (closed) throw new Error('Temporary Relay authority is closed');
      return { binding, genesis, secret: secret.toString('hex') };
    },
    async respond(frame) {
      if (closed || !fieldsMatch(frame, ['kind', 'request']) || typeof frame.kind !== 'string' ||
          !Object.hasOwn(requestDomains, frame.kind)) return null;
      const { kind, request } = frame;
      const transition = kind === 'transition';
      const required = transition ? [...requestFields, 'action', 'predecessor', 'successor'] : [...requestFields, 'head'];
      if (!fieldsMatch(request, required) || !bindingFields.every(field => request[field] === binding[field]) ||
          !hexID(request.nonce) || !hexID(request.mac)) return null;
      const { issuedAtMs, expiresAtMs } = request;
      const now = clock();
      if (!positiveInt(now) || !positiveInt(issuedAtMs) || !positiveInt(expiresAtMs) ||
          issuedAtMs - now > maxClockLeadMs || now >= expiresAtMs || expiresAtMs - issuedAtMs > 5000) return null;

      const parts = bindingFields.map(field => binding[field]);
      parts.push(request.nonce);
      if (transition) {
        const { action, predecessor, successor } = request;
        if (!['prepare', 'finalize'].includes(action) || !validHead(predecessor) || !validHead(successor) ||
            successor.revision !== predecessor.revision + 1 || successor.operation === predecessor.operation) return null;
        parts.push(action, ...headParts(predecessor), ...headParts(successor));
      } else {
        if (!validHead(request.head)) return null;
        parts.push(...headParts(request.head));
      }
      parts.push(String(issuedAtMs), String(expiresAtMs));
      const domain = `pawtalk-relay-host-${requestDomains[kind]}`;
      if (!timingSafeEqual(mac(`${domain}-request-v1`, parts), Buffer.from(request.mac, 'hex'))) return null;

      // The Windows Go and Node clocks can sample opposite sides of a clock
      // tick. Wait for a verified request's signed window before using it.
      if (now < issuedAtMs) await delay(maxClockLeadMs);
      const observedAt = clock();
      if (closed || !positiveInt(observedAt) || observedAt < issuedAtMs || observedAt >= expiresAtMs) return null;

      if (kind === 'genesis') {
        if (!available || !sameHead(committed, request.head)) return null;
        available = false;
      } else if (available) return null;
      else if (kind === 'observe') {
        if (pending || !sameHead(committed, request.head)) return null;
      } else {
        const { action, predecessor, successor } = request;
        if (action === 'prepare') {
          if (!sameHead(predecessor, committed) || (pending && !sameHead(pending, successor))) return null;
          pending = Object.freeze({ ...successor });
        } else if (pending) {
          if (!sameHead(predecessor, committed) || !sameHead(successor, pending)) return null;
          previous = committed;
          committed = pending;
          pending = undefined;
        } else if (!sameHead(successor, committed) || !sameHead(predecessor, previous)) {
          return null;
        }
      }
      return { mac: mac(`${domain}-response-v1`, parts).toString('hex') };
    },
    confirms(value) {
      return !closed && !available && !pending && fieldsMatch(value, ['relayId', 'generation', 'storage']) &&
        value.relayId === binding.relayId && value.generation === binding.generation && value.storage === 'volatile';
    },
    close() {
      closed = true;
      secret.fill(0);
    },
  };
}

module.exports = { prepareRoomRelayAuthority };
