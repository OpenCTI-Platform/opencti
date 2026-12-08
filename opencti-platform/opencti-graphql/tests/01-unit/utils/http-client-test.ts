import { once } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { getHttpClient } from '../../../src/utils/http-client';

const routes: Record<string, (res: http.ServerResponse) => void> = {
  '/three-kilobytes': (res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.write('a'.repeat(1000));
    res.write('b'.repeat(1000));
    res.end('c'.repeat(1000));
  },
  '/never-ends-after-two-kilobytes': (res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.write('a'.repeat(2000));
  },
};

describe('getHttpClient: maxContentLength', () => {
  let server: http.Server;
  let baseURL: string;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const route = routes[req.url ?? ''];
      if (route) {
        route(res);
      } else {
        res.writeHead(404).end();
      }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    baseURL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(() => {
    server.closeAllConnections();
    server.close();
  });

  it('should read a body up to maxContentLength', async () => {
    const response = await getHttpClient({ baseURL, responseType: 'text', maxContentLength: 3000 }).get('/three-kilobytes');
    const error = getHttpClient({ baseURL, responseType: 'arraybuffer', maxContentLength: 2999 }).get('/three-kilobytes');

    expect(response.data).toHaveLength(3000);
    await expect(error).rejects.toThrow('maxContentLength size of 2999 exceeded');
  });

  it('should stop reading a body as soon as it goes over maxContentLength', async () => {
    const error = getHttpClient({ baseURL, responseType: 'json', maxContentLength: 1000 }).get('/never-ends-after-two-kilobytes');

    await expect(error).rejects.toThrow('maxContentLength size of 1000 exceeded');
  });

  it('should stop reading a stream as soon as it goes over maxContentLength', async () => {
    const response = await getHttpClient({ baseURL, responseType: 'stream', maxContentLength: 1000 }).get('/never-ends-after-two-kilobytes');
    const read = async () => {
      for await (const chunk of response.data) {
        expect(chunk).toBeDefined();
      }
    };

    await expect(read()).rejects.toThrow('maxContentLength size of 1000 exceeded');
  });

  it('should not limit a body without maxContentLength', async () => {
    const response = await getHttpClient({ baseURL, responseType: 'text' }).get('/three-kilobytes');

    expect(response.data).toHaveLength(3000);
  });
});
