import type { FriendsTypingAccess } from './FriendsTyping';

type Desktop = NonNullable<Window['desktop']>;
type Scope = { peerId: string; token: string };
type TypingEvent = { sessionId: string; type: 'connected' | 'typing' | 'closed'; expiresAtMs?: number };

// The preload advertises this only after the installed native lane is
// qualified. Until then the Friends screen receives no typing provider.
export function createFriendsTypingDesktopAccess(desktop: Desktop | undefined): FriendsTypingAccess | undefined {
  if (desktop?.friendsTypingAvailable !== true || !desktop.openFriendsTypingWindow ||
      !desktop.requestFriendsTypingWindow || !desktop.publishFriendsTypingWindow ||
      !desktop.closeFriendsTypingWindow || !desktop.onFriendsTypingWindowEvent) return undefined;
  type Subscription = { scope: Scope; id: string | null; wanted: boolean; signal: AbortSignal };
  let current: Subscription | undefined;
  const open = desktop.openFriendsTypingWindow;
  const request = desktop.requestFriendsTypingWindow;
  const publish = desktop.publishFriendsTypingWindow;
  const close = desktop.closeFriendsTypingWindow;
  const listen = desktop.onFriendsTypingWindowEvent;
  return {
    enabled: true,
    subscribe(scope, signal, observe) {
      if (signal.aborted) return;
      const subscription: Subscription = { scope, id: null, wanted: false, signal };
      current = subscription;
      const pending: TypingEvent[] = [];
      const session = { async publish(publishSignal: AbortSignal) {
        if (publishSignal.aborted || signal.aborted || current !== subscription || !subscription.id ||
            await publish(subscription.id) !== true) throw new Error('Typing lane unavailable');
      } };
      function deliver(event: TypingEvent) {
        if (signal.aborted || current !== subscription || event.sessionId !== subscription.id) return;
        if (event.type === 'typing' && Number.isSafeInteger(event.expiresAtMs)) {
          observe({ session, type: 'typing', expiresAtMs: event.expiresAtMs! });
        } else if (event.type === 'connected' || event.type === 'closed') observe({ session, type: event.type });
      }
      const unsubscribe = listen(event => {
        if (!subscription.id) {
          if (pending.length < 4) pending.push(event);
          return;
        }
        deliver(event);
      });
      function stop() {
        unsubscribe();
        if (current === subscription) current = undefined;
        if (subscription.id) void close(subscription.id).catch(() => {});
      }
      signal.addEventListener('abort', stop, { once: true });
      void open(scope).then(id => {
        if (typeof id !== 'string' || !/^[a-f0-9]{32}$/u.test(id)) return;
        subscription.id = id;
        if (signal.aborted || current !== subscription) { void close(id).catch(() => {}); return; }
        for (const event of pending) deliver(event);
        pending.length = 0;
        if (subscription.wanted) void request(id, true).catch(() => {});
      }).catch(() => { if (current === subscription) current = undefined; });
    },
    request(scope, signal, nonempty) {
      const subscription = current;
      if (!subscription || signal.aborted || subscription.signal.aborted ||
          subscription.scope.peerId !== scope.peerId || subscription.scope.token !== scope.token) return;
      subscription.wanted = nonempty;
      if (subscription.id) void request(subscription.id, nonempty).catch(() => {});
    },
  };
}
