import { useState, useEffect } from 'react';

interface UseNetworkCheckResult {
  isReachable: boolean | null;
  isLoading: boolean;
}

const useNetworkCheck = (url?: string | null): UseNetworkCheckResult => {
  const [isReachable, setIsReachable] = useState<boolean | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(!!url);

  useEffect(() => {
    // Without a URL there is nothing to check: the hook reports unreachable below.
    if (!url) return undefined;
    let cancelled = false;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    setIsLoading(true);

    const checkNetwork = async () => {
      try {
        await fetch(url, {
          method: 'HEAD',
          mode: 'no-cors',
          signal: controller.signal,
        });
        if (!cancelled) setIsReachable(true);
      } catch {
        if (!cancelled) setIsReachable(false);
      } finally {
        clearTimeout(timeoutId);
        if (!cancelled) setIsLoading(false);
      }
    };

    checkNetwork();
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
      controller.abort();
    };
  }, [url]);

  return { isReachable: url ? isReachable : false, isLoading: url ? isLoading : false };
};

export default useNetworkCheck;
