import { useLayoutEffect, useRef, useState } from 'react';
import { Icon } from './Controls';
import { t } from './i18n';

const debounceMs = 180;
const publishIntervalMs = 2000;
const maxLifetimeMs = 5000;

type Session = { publish(signal: AbortSignal): void | Promise<void> };
type Event = { session: Session } & (
  { type: 'connected' | 'closed' } | { type: 'typing'; expiresAtMs: number }
);

// The optional provider owns Signal authentication, authorization and live
// transport. This presentation boundary has no fallback to the mailbox.
export type FriendsTypingAccess = {
  enabled?: boolean;
  subscribe(scope: { peerId: string; token: string }, signal: AbortSignal, observe: (event: Event) => void): void;
  request?(scope: { peerId: string; token: string }, signal: AbortSignal, nonempty: boolean): void;
};

export function useFriendsTyping(access: FriendsTypingAccess | undefined, peerId: string | undefined, token: string | undefined,
  onClear: (callback: () => void) => () => void) {
  const [active, setActive] = useState<{ access: FriendsTypingAccess; peerId: string; token: string }>();
  const localInput = useRef<(nonempty: boolean) => void>(() => {});

  useLayoutEffect(() => {
    setActive(undefined);
    if (!access || access.enabled === false || !peerId || !token) return;
    const identity = { access, peerId, token };
    const seen = new WeakSet<Session>();
    let subscription: AbortController | undefined;
    let connection: { session: Session; controller: AbortController } | undefined;
    let permanentlyCleared = false;
    let sendTimer: ReturnType<typeof setTimeout> | undefined;
    let receiveTimer: ReturnType<typeof setTimeout> | undefined;
    let lastSent = -Infinity;
    let lastRequest = -Infinity;
    let expiresAt = 0;
    let busy = false;
    const foreground = () => !permanentlyCleared && !document.hidden && document.hasFocus();

    function clearConnection() {
      clearTimeout(sendTimer);
      clearTimeout(receiveTimer);
      sendTimer = undefined;
      receiveTimer = undefined;
      const previous = connection;
      connection = undefined;
      previous?.controller.abort();
      lastSent = -Infinity;
      expiresAt = 0;
      busy = false;
      setActive(undefined);
    }

    function close() {
      const previous = subscription;
      subscription = undefined;
      clearConnection();
      previous?.abort();
    }

    function open() {
      if (!foreground() || subscription) return;
      const opening = new AbortController();
      subscription = opening;
      try {
        access?.subscribe({ peerId: identity.peerId, token: identity.token }, opening.signal, event => {
          if (subscription !== opening || !foreground()) return;
          if (event.type === 'connected') {
            if (seen.has(event.session)) return;
            seen.add(event.session);
            clearConnection();
            connection = { session: event.session, controller: new AbortController() };
            return;
          }
          if (connection?.session !== event.session) return;
          if (event.type === 'closed') {
            clearConnection();
            return;
          }
          if (event.type !== 'typing') return;
          const lifetime = event.expiresAtMs - Date.now();
          if (!Number.isSafeInteger(event.expiresAtMs) || lifetime <= 0 || lifetime > maxLifetimeMs || event.expiresAtMs <= expiresAt) return;
          expiresAt = event.expiresAtMs;
          clearTimeout(receiveTimer);
          setActive(identity);
          receiveTimer = setTimeout(() => setActive(undefined), lifetime);
        });
      } catch { close(); }
    }

    localInput.current = nonempty => {
      const target = connection;
      if (!nonempty) {
        if (subscription && access.request) {
          try { access.request({ peerId: identity.peerId, token: identity.token }, subscription.signal, false); }
          catch { /* Optional typing is not a message. */ }
        }
        clearTimeout(sendTimer);
        sendTimer = undefined;
        return;
      }
      if (subscription && access.request && foreground() && performance.now() - lastRequest >= publishIntervalMs) {
        lastRequest = performance.now();
        try { access.request({ peerId: identity.peerId, token: identity.token }, subscription.signal, true); }
        catch { /* Optional typing is not a message. */ }
      }
      if (!target || !foreground() || sendTimer !== undefined || busy) return;
      sendTimer = setTimeout(async () => {
        sendTimer = undefined;
        if (connection !== target || !foreground()) return;
        lastSent = performance.now();
        busy = true;
        try { await target.session.publish(target.controller.signal); }
        catch { /* A lost pulse is never queued for retry. */ }
        finally { if (connection === target) busy = false; }
      }, Math.max(debounceMs, lastSent + publishIntervalMs - performance.now()));
    };

    function clear() {
      permanentlyCleared = true;
      close();
    }
    function visibility() { if (foreground()) open(); else close(); }
    const unsubscribe = onClear(clear);
    window.addEventListener('focus', open);
    window.addEventListener('blur', close);
    document.addEventListener('visibilitychange', visibility);
    open();
    return () => {
      clear();
      localInput.current = () => {};
      unsubscribe();
      window.removeEventListener('focus', open);
      window.removeEventListener('blur', close);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [access, access?.enabled, peerId, token, onClear]);

  return {
    active: active !== undefined && active.access === access && active.peerId === peerId && active.token === token && access?.enabled !== false,
    input: (nonempty: boolean) => localInput.current(nonempty),
  };
}

export function FriendsTypingIndicator() {
  return <div className="chat-composer-activity" role="status">
    <span className="chat-typing-paws" aria-hidden="true"><Icon name="paw" size={12}/><Icon name="paw" size={12}/></span>
    <span className="chat-activity-label">{t('Печатает…')}</span>
  </div>;
}
