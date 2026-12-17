import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RequestParameters } from 'relay-runtime';
import { createPongWatchdog, createSubscriptionClient, environment, getDataID, handleError, handleErrorInForm, MESSAGING$, PONG_TIMEOUT } from './environment';

describe('getDataID', () => {
  it('does not collide a Connector with a Synchronizer sharing the same id (sync twin connector)', () => {
    const id = '3753c425-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'Connector')).not.toBe(getDataID({ id }, 'Synchronizer'));
  });

  it('does not collide a UserLogin with the Log of the same activity event', () => {
    const id = '5a1c0e2b-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'UserLogin')).not.toBe(getDataID({ id }, 'Log'));
  });

  it('does not collide a workflow save result with the EntitySetting it carries the id of', () => {
    const id = '7c2e9d41-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'WorkflowDefinitionMutationResult')).not.toBe(getDataID({ id }, 'EntitySetting'));
  });

  it('does not collide the criterion of a PIR explanation with the PIR criterion it refers to', () => {
    const id = '7c2d9f40-0000-4000-8000-000000000000';
    expect(getDataID({ id }, 'PirExplanationCriterion')).not.toBe(getDataID({ id }, 'PirCriterion'));
    expect(getDataID({ id }, 'PirCriterion')).toBe(id);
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

describe('subscription client', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('keeps reconnecting while the connection cannot open (node down, network lost)', async () => {
    vi.useFakeTimers();
    let sockets = 0;
    // A socket that never opens: the browser fires an error event, then a close event
    class UnreachableSocket {
      static CONNECTING = 0;

      static OPEN = 1;

      static CLOSING = 2;

      static CLOSED = 3;

      readyState = UnreachableSocket.CONNECTING;

      onerror: ((event: Event) => void) | null = null;

      onclose: ((event: CloseEvent) => void) | null = null;

      constructor() {
        sockets += 1;
        setTimeout(() => {
          this.readyState = UnreachableSocket.CLOSED;
          this.onerror?.(new Event('error'));
          this.onclose?.(new CloseEvent('close', { code: 1006 }));
        }, 0);
      }

      close() {}

      send() {}
    }
    const client = createSubscriptionClient('ws://localhost/graphql', UnreachableSocket);
    const error = vi.fn();
    const unsubscribe = client.subscribe({ query: 'subscription { me { id } }' }, { next: () => {}, error, complete: () => {} });
    await vi.advanceTimersByTimeAsync(30000);
    unsubscribe();
    // Not awaited: it waits for the pending reconnection
    client.dispose();
    // The subscription is never failed, and the socket is opened again and again
    expect(error).not.toHaveBeenCalled();
    expect(sockets).toBeGreaterThan(2);
  });

  it('opens a new socket for the next subscription after the server ended the session (4401)', async () => {
    vi.useFakeTimers();
    const opened: SessionSocket[] = [];
    // The first socket is closed by the server with 4401 once it is initialised, as for an ended session
    class SessionSocket {
      static CONNECTING = 0;

      static OPEN = 1;

      static CLOSING = 2;

      static CLOSED = 3;

      readyState = SessionSocket.CONNECTING;

      protocol = 'graphql-transport-ws';

      onopen: (() => void) | null = null;

      onerror: ((event: Event) => void) | null = null;

      onclose: ((event: CloseEvent) => void) | null = null;

      onmessage: ((event: MessageEvent) => void) | null = null;

      constructor() {
        opened.push(this);
        setTimeout(() => {
          this.readyState = SessionSocket.OPEN;
          this.onopen?.();
        }, 0);
      }

      send(data: string) {
        if (JSON.parse(data).type === 'connection_init' && opened.length === 1) {
          setTimeout(() => {
            this.readyState = SessionSocket.CLOSED;
            this.onclose?.(new CloseEvent('close', { code: 4401, reason: 'Unauthorized' }));
          }, 0);
        }
      }

      close() {}
    }
    const client = createSubscriptionClient('ws://localhost/graphql', SessionSocket);
    const firstError = vi.fn();
    client.subscribe({ query: 'subscription { me { id } }' }, { next: () => {}, error: firstError, complete: () => {} });
    await vi.advanceTimersByTimeAsync(30000);
    // Fatal for the subscriptions of that socket, which is not reopened on its own
    expect(firstError).toHaveBeenCalledOnce();
    expect(opened).toHaveLength(1);

    // Once logged in again, the next subscription connects with the same client
    const unsubscribe = client.subscribe({ query: 'subscription { me { id } }' }, { next: () => {}, error: vi.fn(), complete: () => {} });
    await vi.advanceTimersByTimeAsync(0);
    expect(opened).toHaveLength(2);
    unsubscribe();
    client.dispose();
  });
});

describe('GraphQL CSRF prevention header', () => {
  const operation = {
    id: null,
    cacheID: 'EnvironmentTestMutation',
    name: 'EnvironmentTestMutation',
    operationKind: 'mutation',
    text: 'mutation EnvironmentTestMutation($file: Upload) { uploadImport(file: $file) { id } }',
    metadata: {},
  } as RequestParameters;

  // The fetch options of the request that Relay sends for the given variables
  const sendRequest = async (variables: Record<string, unknown>) => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ data: { uploadImport: null } }), {
      headers: { 'Content-Type': 'application/json' },
    }));
    vi.stubGlobal('fetch', fetchMock);
    await environment.getNetwork().execute(operation, variables, {}).toPromise();
    const calls = fetchMock.mock.calls as unknown as [string, RequestInit][];
    return calls[0][1];
  };

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends x-apollo-operation-name on a JSON request', async () => {
    const options = await sendRequest({ file: null });
    expect(typeof options.body).toBe('string');
    expect(options.headers).toMatchObject({ 'x-apollo-operation-name': 'EnvironmentTestMutation', 'Content-Type': 'application/json' });
  });

  it('sends x-apollo-operation-name on an upload', async () => {
    const options = await sendRequest({ file: new File(['content'], 'upload.txt') });
    expect(options.body).toBeInstanceOf(FormData);
    expect(options.headers).toMatchObject({ 'x-apollo-operation-name': 'EnvironmentTestMutation' });
  });
});
