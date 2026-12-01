import { useState, useEffect } from 'react';

interface UseNetworkCheckResult {
  isReachable: boolean | null;
  isLoading: boolean;
}

interface CheckResult {
  url: string;
  isReachable: boolean;
}

const useNetworkCheck = (url?: string | null): UseNetworkCheckResult => {
  // The result is kept with the URL it was checked for, so a result of a
  // previous URL is never reported while the current one is being checked.
  const [result, setResult] = useState<CheckResult | null>(null);

  useEffect(() => {
    // Without a URL there is nothing to check: the hook reports unreachable below.
    // The last result is dropped, so setting the same URL again checks it anew.
    if (!url) {
      setResult(null);
      return undefined;
    }
    let cancelled = false;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);

    const checkNetwork = async () => {
      let isReachable: boolean;
      try {
        await fetch(url, {
          method: 'HEAD',
          mode: 'no-cors',
          signal: controller.signal,
        });
        isReachable = true;
      } catch {
        isReachable = false;
      } finally {
        clearTimeout(timeoutId);
      }
      if (!cancelled) setResult({ url, isReachable });
    };

    checkNetwork();
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
      controller.abort();
    };
  }, [url]);

  if (!url) return { isReachable: false, isLoading: false };
  if (result?.url !== url) return { isReachable: null, isLoading: true };
  return { isReachable: result.isReachable, isLoading: false };
};

export default useNetworkCheck;
