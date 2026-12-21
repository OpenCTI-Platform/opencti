import { once } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { testSync } from '../../../src/domain/connector-utils';
import { fetchRemoteStreams } from '../../../src/domain/connector';
import { testContext, ADMIN_USER } from '../../utils/testQuery';

// Outbound requests configuration: the switch and the allow list are read at each request
const outbound = vi.hoisted(() => ({ blocked: false, allowList: [] as string[] }));
vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/config/conf')>();
  return {
    ...actual,
    get OUTBOUND_BLOCK_INTERNAL_DESTINATIONS() {
      return outbound.blocked;
    },
    get OUTBOUND_ALLOW_LIST() {
      return outbound.allowList;
    },
  };
});

const BLOCKED_MESSAGE = 'is an internal network address';

describe('Synchronizer: internal destinations', () => {
  let server: http.Server;
  let port: number;

  beforeAll(async () => {
    // Remote OpenCTI stream, and a path that redirects it to another internal address
    server = http.createServer((req, res) => {
      if (req.url?.startsWith('/redirect/')) {
        res.writeHead(302, { Location: `http://127.0.0.2:${port}/stream/live` }).end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write(`event: connected\ndata: ${JSON.stringify({ connectionId: 'connection-id' })}\n\n`);
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    port = (server.address() as AddressInfo).port;
  });

  afterAll(() => {
    server.closeAllConnections();
    server.close();
  });

  afterEach(() => {
    outbound.blocked = false;
    outbound.allowList = [];
  });

  const buildSync = (uri: string) => ({ uri, stream_id: 'live', token: '', ssl_verify: false });

  it('should connect to an allowed remote OpenCTI', async () => {
    outbound.blocked = true;
    outbound.allowList = ['127.0.0.1'];
    await expect(testSync(testContext, ADMIN_USER, buildSync(`http://127.0.0.1:${port}`))).resolves.toBe('Connection success');
  });

  it('should refuse a remote OpenCTI on an internal address', async () => {
    outbound.blocked = true;
    await expect(testSync(testContext, ADMIN_USER, buildSync(`http://127.0.0.1:${port}`)))
      .rejects.toThrow(`Synchronizer: the destination 127.0.0.1 ${BLOCKED_MESSAGE}`);
  });

  it('should refuse a redirect of the remote OpenCTI to an internal address', async () => {
    outbound.blocked = true;
    outbound.allowList = ['127.0.0.1'];
    await expect(testSync(testContext, ADMIN_USER, buildSync(`http://127.0.0.1:${port}/redirect`)))
      .rejects.toThrow(`Synchronizer: the destination 127.0.0.2 ${BLOCKED_MESSAGE}`);
  });

  it('should give the reason when the streams of an internal address are refused', async () => {
    outbound.blocked = true;
    const error = await fetchRemoteStreams(testContext, ADMIN_USER, { uri: `http://127.0.0.1:${port}`, token: '', ssl_verify: false }).catch((e) => e);
    expect(error.message).toEqual('Error getting the streams from remote OpenCTI');
    expect(error.extensions.data.cause).toContain(`Synchronizer: the destination 127.0.0.1 ${BLOCKED_MESSAGE}`);
  });
});
