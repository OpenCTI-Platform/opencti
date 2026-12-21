import { once } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { getHttpClient } from '../../../src/utils/http-client';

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

describe('getHttpClient: internal destinations', () => {
  let server: http.Server;
  let port: number;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      if (req.url === '/redirect-to-ip') {
        res.writeHead(302, { Location: `http://127.0.0.2:${port}/ok` }).end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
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

  it('should reach an internal destination while they are not blocked', async () => {
    const client = getHttpClient({ responseType: 'json', feature: 'Test feed' });
    const response = await client.get(`http://127.0.0.1:${port}/ok`);
    expect(response.data).toEqual({ ok: true });
  });

  it('should block an internal IP address before sending the request', async () => {
    outbound.blocked = true;
    const client = getHttpClient({ responseType: 'json', feature: 'Test feed' });
    await expect(client.get(`http://127.0.0.1:${port}/ok`)).rejects.toThrow(`Test feed: the destination 127.0.0.1 ${BLOCKED_MESSAGE}`);
  });

  // localhost goes through the proxy of the test configuration: its addresses are resolved and checked before the request
  it('should block a host name resolved to an internal address behind a proxy', async () => {
    outbound.blocked = true;
    const client = getHttpClient({ responseType: 'json', feature: 'Test feed' });
    await expect(client.get(`http://localhost:${port}/ok`)).rejects.toThrow(`the destination localhost ${BLOCKED_MESSAGE}`);
  });

  // call() uses no proxy: the socket lookup checks the host name when connecting
  it('should block a host name resolved to an internal address when connecting', async () => {
    outbound.blocked = true;
    const client = getHttpClient({ responseType: 'json', feature: 'Webhook' });
    const error = await client.call({ url: `http://localhost:${port}/ok`, method: 'POST', data: {} }).catch((e) => e);
    expect(error.code).toEqual('ERR_INTERNAL_DESTINATION_BLOCKED');
    expect(error.message).toContain(`Webhook: the destination localhost ${BLOCKED_MESSAGE}`);
    await expect(client.call({ url: `http://127.0.0.1:${port}/ok`, method: 'POST', data: {} })).rejects.toThrow(BLOCKED_MESSAGE);
  });

  it('should check the requests of a client without a feature', async () => {
    outbound.blocked = true;
    const client = getHttpClient({ responseType: 'json' });
    await expect(client.get(`http://127.0.0.1:${port}/ok`)).rejects.toThrow(`Outbound request: the destination 127.0.0.1 ${BLOCKED_MESSAGE}`);
  });

  it('should not check a trusted client', async () => {
    outbound.blocked = true;
    const client = getHttpClient({ responseType: 'json', trusted: true });
    expect((await client.get(`http://127.0.0.1:${port}/ok`)).data).toEqual({ ok: true });
    expect((await client.call({ url: `http://localhost:${port}/ok` })).data).toEqual({ ok: true });
  });

  it('should reach an allow-listed internal destination', async () => {
    outbound.blocked = true;
    outbound.allowList = ['127.0.0.0/8', 'localhost'];
    const client = getHttpClient({ responseType: 'json', feature: 'Test feed' });
    expect((await client.get(`http://127.0.0.1:${port}/ok`)).data).toEqual({ ok: true });
    expect((await client.call({ url: `http://localhost:${port}/ok` })).data).toEqual({ ok: true });
  });

  it('should block a redirect to an internal IP address', async () => {
    outbound.blocked = true;
    // The first hop is allow-listed, the redirect goes to another internal IP address
    outbound.allowList = ['127.0.0.1'];
    const client = getHttpClient({ responseType: 'json', feature: 'Test feed' });
    await expect(client.get(`http://127.0.0.1:${port}/redirect-to-ip`)).rejects.toThrow(`the destination 127.0.0.2 ${BLOCKED_MESSAGE}`);
  });
});
