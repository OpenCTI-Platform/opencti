import { describe, expect, it, vi } from 'vitest';

const { mockSessionPresenceClose } = vi.hoisted(() => ({ mockSessionPresenceClose: vi.fn() }));

vi.mock('../../../src/modules/session/session-presence-ws', () => ({
  onSessionPresenceConnect: vi.fn(),
  onSessionPresenceClose: mockSessionPresenceClose,
}));

// Only needed to load the server module
vi.mock('../../../src/graphql/graphql', () => ({ default: vi.fn(), createSubscriptionServerOptions: vi.fn() }));
vi.mock('../../../src/http/httpPlatform', () => ({ default: vi.fn() }));
vi.mock('../../../src/http/httpGraphqlContext', () => ({ createGraphqlContext: vi.fn() }));

import { onWsClose, onWsConnection } from '../../../src/http/httpServer';
import { trackSubscriptionSocket } from '../../../src/graphql/subscriptionSockets';

describe('WebSocket server hooks', () => {
  it('should give the upgrade request the express request API and track the socket until it closes', async () => {
    const requestPrototype = { get ip() {
      return '10.0.0.1';
    } };
    const socket = {};
    const request = {};
    onWsConnection(requestPrototype)(socket, request);
    expect(Object.getPrototypeOf(request)).toBe(requestPrototype);
    const state = trackSubscriptionSocket(socket);
    state.activate('1');
    expect(state.activeCount).toEqual(1);

    const ctx = { extra: { socket, request } };
    // graphql-ws waits for the close hook, the unregistration of the session presence included
    mockSessionPresenceClose.mockResolvedValueOnce(undefined);
    await expect(onWsClose(ctx)).resolves.toBeUndefined();
    expect(state.isClosed).toBe(true);
    expect(state.activeCount).toEqual(0);
    // The session presence keeps its own close hook
    expect(mockSessionPresenceClose).toHaveBeenCalledExactlyOnceWith(ctx);
  });
});
