import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuid } from 'uuid';
import { ADMIN_USER } from '../../../utils/testQuery';
import { extractWsSessionContext } from '../../../../src/http/httpServer';
import { killSession, setSession } from '../../../../src/database/redis';

describe('httpServer', () => {
  describe('extractWsSessionContext', async () => {
    // The session read when the socket connected must still be stored (key of the Redis session store)
    const sessionId = uuid();
    const sessionKey = `sess:${sessionId}`;
    beforeAll(async () => {
      await setSession(sessionKey, { user: { id: ADMIN_USER.id } }, 60);
    });
    afterAll(async () => {
      await killSession(sessionKey);
    });

    const context = {
      extra: {
        request: {
          sessionID: sessionId,
          session: {
            user: {
              id: ADMIN_USER.id,
            },
          },
        },
        socket: {
          _socket: {
            remoteAddress: '::1',
          },
        } },
    };

    const brokenContext = {
      extra: {
        request: {
          session: {
            user: '',
          },
        },
        socket: {
          _socket: '',
        },
      },
    };

    it('should initialize context.user correctly and context.batch with required loaders for websocket subscriptions with correct context', async () => {
      const sessionContext = await extractWsSessionContext(context);

      // User is defined
      expect(sessionContext?.user).toBeDefined();
      expect(sessionContext?.user?.id).toEqual(ADMIN_USER.id);
      // Batch is defined
      expect(sessionContext?.batch).toBeDefined();
      expect(sessionContext?.batch?.fileMarkingsBatchLoader.load).toBeTypeOf('function');
      expect(sessionContext?.batch?.markingsBatchLoader.load).toBeTypeOf('function');
    });

    it('should throw an error with broken context', async () => {
      await expect(extractWsSessionContext(brokenContext)).rejects.toThrow('User must be authenticated');
    });

    it('should refuse a session whose user does not exist, and replace the session', async () => {
      const regenerate = vi.fn((callback: (err?: unknown) => void) => callback());
      // A stored session, so the subscription gets past the session check to the user resolution
      const unknownUserContext = {
        extra: {
          request: { sessionID: sessionId, session: { user: { id: '5f0c4a3e-1b7d-4c2e-9a8f-6d3b2e1c0a99' }, regenerate } },
          socket: { _socket: { remoteAddress: '::1' }, close: vi.fn() },
        },
      };
      await expect(extractWsSessionContext(unknownUserContext)).rejects.toThrow('User must be authenticated');
      expect(regenerate).toHaveBeenCalledTimes(1);
    });
  });
});
