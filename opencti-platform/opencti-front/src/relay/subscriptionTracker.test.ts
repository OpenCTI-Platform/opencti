import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD, countActiveSubscriptions, resetSubscriptionTracker, trackSubscription } from './subscriptionTracker';

describe('trackSubscription', () => {
  let warn: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    resetSubscriptionTracker();
    warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    warn.mockRestore();
  });

  const open = (operationName: string, count: number) => Array.from({ length: count }, () => trackSubscription(operationName));

  it('counts the active subscriptions of each operation', () => {
    const labels = open('LabelEditionSubscription', 3);
    open('RootMeSubscription', 1);
    expect(countActiveSubscriptions('LabelEditionSubscription')).toBe(3);
    expect(countActiveSubscriptions('RootMeSubscription')).toBe(1);
    labels[0]();
    expect(countActiveSubscriptions('LabelEditionSubscription')).toBe(2);
  });

  it('releases a subscription once, however many times its release is called', () => {
    const [first] = open('LabelEditionSubscription', 2);
    first();
    first();
    expect(countActiveSubscriptions('LabelEditionSubscription')).toBe(1);
  });

  it('does not warn at the threshold', () => {
    open('LabelEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD);
    expect(warn).not.toHaveBeenCalled();
  });

  it('warns once, naming the operation, when one operation passes the threshold', () => {
    open('LabelEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD + 5);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toContain('LabelEditionSubscription');
  });

  it('does not warn again when the count drops and passes the threshold again', () => {
    const releases = open('LabelEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD + 1);
    releases.forEach((release) => release());
    open('LabelEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD + 1);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('counts each operation on its own', () => {
    open('LabelEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD);
    open('KillChainPhaseEditionSubscription', ACTIVE_SUBSCRIPTIONS_WARNING_THRESHOLD);
    expect(warn).not.toHaveBeenCalled();
  });
});
