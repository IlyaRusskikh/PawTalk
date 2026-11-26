import { useLayoutEffect, useState } from 'react';

type Access = FriendsSystemAccess | 'loading';

export function useFriendsSystemAccess(): Access {
  const { getFriendsSystemAccess, onFriendsSystemAccessChanged } = window.desktop ?? {};
  const [access, setAccess] = useState<Access>(() => {
    if (!getFriendsSystemAccess && !onFriendsSystemAccessChanged) return 'available';
    return getFriendsSystemAccess && onFriendsSystemAccessChanged ? 'loading' : 'unavailable';
  });

  useLayoutEffect(() => {
    if (!getFriendsSystemAccess || !onFriendsSystemAccessChanged) {
      setAccess(!getFriendsSystemAccess && !onFriendsSystemAccessChanged ? 'available' : 'unavailable');
      return;
    }
    setAccess('loading');
    let active = true;
    let version = 0;
    let waitingForFocus = false;
    const foreground = () => !document.hidden && document.hasFocus();

    function apply(next: FriendsSystemAccess) {
      if (!active) return;
      waitingForFocus = next === 'available' && !foreground();
      if (waitingForFocus) setAccess('loading');
      else setAccess(next === 'available' || next === 'locked' ? next : 'unavailable');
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
        apply(next);
      });
    } catch {
      apply('unavailable');
      return;
    }
    window.addEventListener('focus', onForeground);
    document.addEventListener('visibilitychange', onForeground);
    void (async () => {
      try {
        const snapshot = await getFriendsSystemAccess();
        if (current === version) apply(snapshot);
      } catch {
        if (current === version) apply('unavailable');
      }
    })();

    return () => {
      active = false;
      unsubscribe();
      window.removeEventListener('focus', onForeground);
      document.removeEventListener('visibilitychange', onForeground);
    };
  }, [getFriendsSystemAccess, onFriendsSystemAccessChanged]);

  return access;
}
