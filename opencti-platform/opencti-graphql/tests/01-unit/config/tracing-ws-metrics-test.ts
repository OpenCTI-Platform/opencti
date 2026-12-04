import { afterEach, describe, expect, it, vi } from 'vitest';
import { meterManager } from '../../../src/config/tracing';

// The instruments are private: read them to check what is recorded, and with which attributes
const instrument = <T extends object>(name: string) => (meterManager as unknown as Record<string, T>)[name];

describe('WebSocket subscription metrics', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should count the open sockets and record their high-water marks when they close, without attributes', () => {
    const sockets = vi.spyOn(instrument<{ add: (value: number) => void }>('wsSockets'), 'add');
    const maxSubscriptions = vi.spyOn(instrument<{ record: (value: number) => void }>('wsSocketMaxSubscriptionsHistogram'), 'record');
    const maxPending = vi.spyOn(instrument<{ record: (value: number) => void }>('wsSocketMaxPendingSubscribeHistogram'), 'record');
    meterManager.wsSocketOpened();
    meterManager.wsSocketClosed(12, 3);
    expect(sockets.mock.calls).toEqual([[1], [-1]]);
    expect(maxSubscriptions).toHaveBeenCalledExactlyOnceWith(12);
    expect(maxPending).toHaveBeenCalledExactlyOnceWith(3);
  });

  it('should count the active subscriptions', () => {
    const subscriptions = vi.spyOn(instrument<{ add: (value: number) => void }>('wsSubscriptions'), 'add');
    meterManager.wsSubscriptionsChanged(2);
    meterManager.wsSubscriptionsChanged(-2);
    expect(subscriptions.mock.calls).toEqual([[2], [-2]]);
  });
});
