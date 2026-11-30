import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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
  });
});
