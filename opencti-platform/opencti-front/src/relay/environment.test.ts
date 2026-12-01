import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPongWatchdog, getDataID, handleError, handleErrorInForm, MESSAGING$, PONG_TIMEOUT } from './environment';

describe('getDataID', () => {
  it('does not collide a Connector with a Synchronizer sharing the same id (sync twin connector)', () => {
    const id = '3753c425-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'Connector')).not.toBe(getDataID({ id }, 'Synchronizer'));
  });

  it('does not collide a UserLogin with the Log of the same activity event', () => {
    const id = '5a1c0e2b-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'UserLogin')).not.toBe(getDataID({ id }, 'Log'));
  });

  it('keeps the raw id for other types', () => {
    expect(getDataID({ id: 'abc' }, 'Synchronizer')).toBe('abc');
  });
});

describe('form and mutation errors keep the full error', () => {
  const accessRequired = { message: 'Restricted entity already exists, you can request access', extensions: { code: 'ACCESS_REQUIRED', data: { entityIds: ['e1'] } } };
  const relayError = { res: { errors: [accessRequired] } };

  it.each([
    ['handleErrorInForm', () => handleErrorInForm(relayError as unknown as Error, () => {})],
    ['handleError', () => handleError(relayError)],
  ])('%s forwards the error so the Request Access button can show', async (_name, run) => {
    const received: unknown[] = [];
    const subscription = MESSAGING$.messages.subscribe({ next: (messages) => received.push(...messages) });
    run();
    // the message bus is debounced
    await new Promise((resolve) => setTimeout(resolve, 600));
    subscription.unsubscribe();
    expect(received).toHaveLength(1);
    expect(received[0]).toMatchObject({ type: 'error', fullError: accessRequired });
  });
});

describe('pong watchdog of the subscription socket', () => {
  // A ping sent by the client, a pong received from the server
  const SENT = false;
  const RECEIVED = true;

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('terminates the socket when the pong does not come back in time', () => {
    const terminate = vi.fn();
    const watchdog = createPongWatchdog(terminate);
    watchdog.ping(SENT, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT - 1);
    expect(terminate).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(terminate).toHaveBeenCalledTimes(1);
  });

  it('keeps the socket when the pong comes back in time', () => {
    const terminate = vi.fn();
    const watchdog = createPongWatchdog(terminate);
    watchdog.ping(SENT, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT - 1);
    watchdog.pong(RECEIVED, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT);
    expect(terminate).not.toHaveBeenCalled();
  });

  it('does not terminate a socket already closed before the timeout', () => {
    const terminate = vi.fn();
    const watchdog = createPongWatchdog(terminate);
    watchdog.ping(SENT, undefined);
    watchdog.closed(new Event('close'));
    vi.advanceTimersByTime(PONG_TIMEOUT);
    expect(terminate).not.toHaveBeenCalled();
  });

  it('waits from the last ping sent, without stacking timeouts', () => {
    const terminate = vi.fn();
    const watchdog = createPongWatchdog(terminate);
    watchdog.ping(SENT, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT / 2);
    watchdog.ping(SENT, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT - 1);
    expect(terminate).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(terminate).toHaveBeenCalledTimes(1);
  });

  it('ignores the pings sent by the server and the pongs answering them', () => {
    const terminate = vi.fn();
    const watchdog = createPongWatchdog(terminate);
    // A server ping arms nothing
    watchdog.ping(RECEIVED, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT);
    expect(terminate).not.toHaveBeenCalled();
    // The pong sent back to the server does not cancel the wait for the pong of the client ping
    watchdog.ping(SENT, undefined);
    watchdog.pong(SENT, undefined);
    vi.advanceTimersByTime(PONG_TIMEOUT);
    expect(terminate).toHaveBeenCalledTimes(1);
  });
});
