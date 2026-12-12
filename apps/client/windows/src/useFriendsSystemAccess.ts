import { useCallback, useLayoutEffect, useRef, useState } from 'react';

type Access = FriendsSystemAccess | 'loading';

export function useFriendsSystemAccess(): { access: Access; retry?: () => void;
  unlock?: () => Promise<'verified' | 'cancelled' | 'unavailable' | 'stale' | 'focus-required' | 'error'>;
  repair?: () => Promise<'repaired' | 'cancelled' | 'unavailable' | 'stale' | 'focus-required' | 'error'> } {
  const { getFriendsSystemAccess, onFriendsSystemAccessChanged, unlockPaw, repairPawLock } = window.desktop ?? {};
  const [access, setAccess] = useState<Access>(() => {
    if (!getFriendsSystemAccess && !onFriendsSystemAccessChanged) return 'available';
    return getFriendsSystemAccess && onFriendsSystemAccessChanged ? 'loading' : 'unavailable';
  });
  const [canRetry, setCanRetry] = useState(false);
  const requestRetry = useRef<(() => void) | null>(null);
  const retry = useCallback(() => requestRetry.current?.(), []);

  useLayoutEffect(() => {
    setCanRetry(false);
    if (!getFriendsSystemAccess || !onFriendsSystemAccessChanged) {
      setAccess(!getFriendsSystemAccess && !onFriendsSystemAccessChanged ? 'available' : 'unavailable');
      return;
    }
    setAccess('loading');
    const getSnapshot = getFriendsSystemAccess;
    let active = true;
    let version = 0;
    let retryVersion: number | undefined;
    let waitingForFocus = false;
    const foreground = () => !document.hidden && document.hasFocus();

    function apply(next: FriendsSystemAccess) {
      if (!active) return;
      waitingForFocus = next === 'available' && !foreground();
      if (waitingForFocus) setAccess('loading');
      else setAccess(next === 'available' || next === 'locked' || next === 'paw-locked' || next === 'paw-recovery'
        ? next : 'unavailable');
    }

    function onForeground() {
      if (!waitingForFocus || !foreground()) return;
      waitingForFocus = false;
      setAccess('available');
    }

    const current = version;
    let unsubscribe: () => void;
    try {
      unsubscribe = onFriendsSystemAccessChanged(next => {
        version++;
        retryVersion = undefined;
        apply(next);
      });
    } catch {
      apply('unavailable');
      return;
    }
    window.addEventListener('focus', onForeground);
    document.addEventListener('visibilitychange', onForeground);
    async function readSnapshot(current: number) {
      try {
        const snapshot = await getSnapshot();
        if (current === version) apply(snapshot);
      } catch {
        if (current === version) apply('unavailable');
      } finally {
        if (current === retryVersion) retryVersion = undefined;
      }
    }
    requestRetry.current = () => {
      if (retryVersion !== undefined || !foreground()) return;
      retryVersion = ++version;
      setAccess('loading');
      void readSnapshot(retryVersion);
    };
    setCanRetry(true);
    void readSnapshot(current);

    return () => {
      active = false;
      requestRetry.current = null;
      unsubscribe();
      window.removeEventListener('focus', onForeground);
      document.removeEventListener('visibilitychange', onForeground);
    };
  }, [getFriendsSystemAccess, onFriendsSystemAccessChanged]);

  return { access, retry: canRetry ? retry : undefined,
    // Main publishes the new access generation after a verified Hello result.
    // A renderer-side success response must never grant access by itself.
    unlock: unlockPaw, repair: repairPawLock };
}
