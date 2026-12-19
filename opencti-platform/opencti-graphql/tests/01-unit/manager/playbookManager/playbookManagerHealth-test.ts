import { describe, expect, it } from 'vitest';
import { computePlaybookManagerLag, streamEventIdTime } from '../../../../src/manager/playbookManager/playbookManagerHealth';

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

describe('Playbook manager lag health', () => {
  const lastStream = 10 * DAY;
  const firstStream = lastStream - 7 * DAY; // a 7 days retention

  it('reads the time of a stream event id', () => {
    expect(streamEventIdTime('1765472400000-3')).toBe(1765472400000);
    expect(streamEventIdTime(null)).toBe(0);
    expect(streamEventIdTime(undefined)).toBe(0);
    expect(streamEventIdTime('not-an-id')).toBe(0);
  });

  it('is healthy when the consumer is close to the newest event', () => {
    const lag = computePlaybookManagerLag({
      lastProcessedEventId: `${lastStream - 30 * 1000}-0`,
      firstStreamEventId: `${firstStream}-0`,
      lastStreamEventId: `${lastStream}-0`,
      maxLagMs: 10 * MINUTE,
    });
    expect(lag).toEqual({ lagMs: 30 * 1000, isBehindRetention: false, isLagging: false, inGoodHealth: true });
  });

  it('turns red when the consumer lags by more than the threshold, long before the middle of retention', () => {
    // 5.5 hours behind on a 7 days retention: the retention rule alone stays green
    const lag = computePlaybookManagerLag({
      lastProcessedEventId: `${lastStream - 5.5 * HOUR}-0`,
      firstStreamEventId: `${firstStream}-0`,
      lastStreamEventId: `${lastStream}-0`,
      maxLagMs: 10 * MINUTE,
    });
    expect(lag.isBehindRetention).toBe(false);
    expect(lag.isLagging).toBe(true);
    expect(lag.inGoodHealth).toBe(false);
    expect(lag.lagMs).toBe(5.5 * HOUR);
  });

  it('stays red when behind the middle of retention', () => {
    const lag = computePlaybookManagerLag({
      lastProcessedEventId: `${firstStream + HOUR}-0`,
      firstStreamEventId: `${firstStream}-0`,
      lastStreamEventId: `${lastStream}-0`,
      maxLagMs: 100 * DAY,
    });
    expect(lag.isBehindRetention).toBe(true);
    expect(lag.inGoodHealth).toBe(false);
  });

  it('a consumer that never processed an event is unhealthy', () => {
    const lag = computePlaybookManagerLag({
      lastProcessedEventId: null,
      firstStreamEventId: `${firstStream}-0`,
      lastStreamEventId: `${lastStream}-0`,
      maxLagMs: 10 * MINUTE,
    });
    expect(lag.inGoodHealth).toBe(false);
  });
});
