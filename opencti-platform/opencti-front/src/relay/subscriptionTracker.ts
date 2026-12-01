// Development aid: a component that subscribes and is rendered once per list
// row opens one subscription per visible row, which nothing else makes visible.
// Counting the active subscriptions of each operation shows it the first time a
// developer opens such a list. Only called behind `import.meta.env.DEV`.

export const ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD = 10;

const activeSubscriptions = new Map<string, number>();
const warnedOperations = new Set<string>();

/**
 * Count one more active subscription of `operationName`, and warn once per
 * operation when it passes the threshold.
 *
 * @returns A function that releases this subscription; calling it again does nothing.
 */
export const trackSubscription = (operationName: string): (() => void) => {
  const active = (activeSubscriptions.get(operationName) ?? 0) + 1;
  activeSubscriptions.set(operationName, active);
  if (active > ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD && !warnedOperations.has(operationName)) {
    warnedOperations.add(operationName);
    console.warn(
      `[relay] ${active} subscriptions ${operationName} are active at the same time. ` +
        'A component that subscribes is probably mounted once per list row: mount it only while it is visible ' +
        '(see .github/instructions/frontend/patterns/relay-data-fetching.md).',
    );
  }
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const remaining = (activeSubscriptions.get(operationName) ?? 1) - 1;
    if (remaining > 0) {
      activeSubscriptions.set(operationName, remaining);
    } else {
      activeSubscriptions.delete(operationName);
    }
  };
};

export const countActiveSubscriptions = (operationName: string) => activeSubscriptions.get(operationName) ?? 0;

// For tests only.
export const resetSubscriptionTracker = () => {
  activeSubscriptions.clear();
  warnedOperations.clear();
};
