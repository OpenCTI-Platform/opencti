import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Client as Elk8Client } from '@elastic/elasticsearch';
import { Client as Elk9Client } from '@elastic/elasticsearch-v9';
import { Client as OpenClient } from '@opensearch-project/opensearch';
import { checkEngineReachable, decideEngineClient, probeEngine, resolveEngineClient } from '../../../src/database/engine-detection';

describe('engine detection: decideEngineClient', () => {
  it.each([
    ['Elasticsearch 8', { version: { number: '8.19.0', build_flavor: 'default' } }, 'elasticsearch8'],
    ['Elasticsearch 9', { version: { number: '9.1.0', build_flavor: 'default' } }, 'elasticsearch9'],
    ['a future Elasticsearch major', { version: { number: '10.0.0' } }, 'elasticsearch9'],
    ['Elasticsearch 7, kept on the 8.x client', { version: { number: '7.17.28' } }, 'elasticsearch8'],
    ['an unreadable version, kept on the 8.x client', { version: { number: 'not-a-version' } }, 'elasticsearch8'],
    ['no version at all, kept on the 8.x client', {}, 'elasticsearch8'],
    ['Elastic Serverless, whatever its version number', { version: { number: '8.11.0', build_flavor: 'serverless' } }, 'elasticsearch9'],
    ['OpenSearch', { version: { distribution: 'opensearch', number: '3.7.0' } }, 'opensearch'],
    ['OpenSearch in compatibility mode', { version: { number: '7.10.2' }, tagline: 'The OpenSearch Project: https://opensearch.org/' }, 'opensearch'],
    ['an unknown distribution, treated as Elasticsearch', { version: { distribution: 'other', number: '8.5.0' } }, 'elasticsearch8'],
  ])('should map %s', (_label, info, expected) => {
    expect(decideEngineClient(info)).toBe(expected);
  });
});

describe('engine detection: resolveEngineClient', () => {
  it('should read the server in auto mode', async () => {
    const probe = vi.fn(async () => ({ version: { number: '9.1.0' } }));
    expect(await resolveEngineClient('auto', null, probe)).toEqual({ client: 'elasticsearch9', version: '9.1.0', source: 'detection', serverless: false });
    expect(probe).toHaveBeenCalledOnce();
  });

  it('should trust a forced client without reading the server', async () => {
    const probe = vi.fn();
    expect(await resolveEngineClient('elasticsearch8', null, probe)).toEqual({ client: 'elasticsearch8', source: 'configuration', serverless: false });
    expect(probe).not.toHaveBeenCalled();
  });

  it('should report Elastic Serverless when the server is read', async () => {
    const probe = vi.fn(async () => ({ version: { number: '8.11.0', build_flavor: 'serverless' } }));
    expect(await resolveEngineClient('auto', null, probe)).toEqual({ client: 'elasticsearch9', version: '8.11.0', source: 'detection', serverless: true });
  });

  it('should refuse an unknown client', async () => {
    await expect(resolveEngineClient('elk', null, vi.fn())).rejects.toThrow('Invalid elasticsearch:engine_client');
  });

  it('should pick OpenSearch with AWS SigV4 without reading the server', async () => {
    const probe = vi.fn();
    expect(await resolveEngineClient('auto', 'eu-west-1', probe)).toEqual({ client: 'opensearch', source: 'aws', serverless: false });
    expect(probe).not.toHaveBeenCalled();
  });

  it('should accept OpenSearch forced with AWS SigV4, and refuse an Elasticsearch client', async () => {
    expect((await resolveEngineClient('opensearch', 'eu-west-1', vi.fn())).client).toBe('opensearch');
    await expect(resolveEngineClient('elasticsearch9', 'eu-west-1', vi.fn())).rejects.toThrow('must be opensearch with AWS SigV4');
  });
});

describe('engine detection: probeEngine', () => {
  let server: Server;
  let baseUrl: string;
  let lastHeaders: IncomingHttpHeaders = {};
  let answer: { status: number; body: string } = { status: 200, body: '{}' };

  beforeAll(async () => {
    server = createServer((req, res) => {
      lastHeaders = req.headers;
      res.writeHead(answer.status, { 'content-type': 'application/json' });
      res.end(answer.body);
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise((resolve) => {
      server.close(resolve);
    });
  });

  const connection = (overrides: Record<string, unknown> = {}) => ({
    url: baseUrl, auth: {}, rejectUnauthorized: true, timeout: 5000, ...overrides,
  });

  it('should return the server answer, sent with basic credentials', async () => {
    answer = { status: 200, body: JSON.stringify({ version: { number: '9.1.0' } }) };
    const info = await probeEngine(connection({ auth: { username: 'elastic', password: 'changeme' } }));

    expect(info.version?.number).toBe('9.1.0');
    expect(lastHeaders.authorization).toBe(`Basic ${Buffer.from('elastic:changeme').toString('base64')}`);
  });

  it('should send an API key, given encoded or as id and key', async () => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({ auth: { apiKey: 'ZW5jb2RlZA==' } }));
    expect(lastHeaders.authorization).toBe('ApiKey ZW5jb2RlZA==');
    await probeEngine(connection({ auth: { apiKey: { id: 'id', api_key: 'key' } } }));
    expect(lastHeaders.authorization).toBe(`ApiKey ${Buffer.from('id:key').toString('base64')}`);
  });

  it('should use credentials written in the URL, without sending them in the URL', async () => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({ url: baseUrl.replace('http://', 'http://user:p%40ss@') }));
    expect(lastHeaders.authorization).toBe(`Basic ${Buffer.from('user:p@ss').toString('base64')}`);
  });

  it('should use the URL credentials over the configured ones, as the clients do', async () => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({
      url: baseUrl.replace('http://', 'http://opencti:url-password@'),
      auth: { username: 'elastic', password: 'changeme' },
    }));
    expect(lastHeaders.authorization).toBe(`Basic ${Buffer.from('opencti:url-password').toString('base64')}`);
  });

  it('should use the credentials of the first URL holding a user and a password, as the clients do', async () => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({
      url: [baseUrl, 'http://opencti:url-password@127.0.0.1:1'],
      auth: { username: 'elastic', password: 'changeme' },
    }));
    expect(lastHeaders.authorization).toBe(`Basic ${Buffer.from('opencti:url-password').toString('base64')}`);
  });

  it('should use the configured credentials when the URL only holds a user', async () => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({ url: baseUrl.replace('http://', 'http://opencti@'), auth: { username: 'elastic', password: 'a-strong-password' } }));
    expect(lastHeaders.authorization).toBe(`Basic ${Buffer.from('elastic:a-strong-password').toString('base64')}`);
  });

  it.each([
    ['a password in the URL and a configured user', 'http://:changeme@', { username: 'opencti' }],
    ['a user in the URL and a configured password', 'http://opencti@', { password: 'changeme' }],
    ['a configured user only', 'http://', { username: 'opencti' }],
  ])('should send no credentials with %s, as the clients need a complete pair', async (_label, prefix, auth) => {
    answer = { status: 200, body: '{}' };
    await probeEngine(connection({ url: baseUrl.replace('http://', prefix), auth }));
    expect(lastHeaders.authorization).toBeUndefined();
  });

  it('should stop on a refused probe, such as a missing privilege', async () => {
    answer = { status: 403, body: '{"error":"forbidden"}' };
    await expect(probeEngine(connection())).rejects.toThrow('refused the version probe');
  });

  it('should stop on an unreadable answer', async () => {
    answer = { status: 200, body: 'not json' };
    await expect(probeEngine(connection())).rejects.toThrow('unreadable response');
  });

  it('should stop when the server cannot be reached', async () => {
    await expect(probeEngine(connection({ url: 'http://127.0.0.1:1' }))).rejects.toThrow('Search engine seems down');
  });
});

describe('engine detection: checkEngineReachable', () => {
  let server: Server;
  let baseUrl: string;
  let status = 200;

  beforeAll(async () => {
    server = createServer((_req, res) => {
      // The Elasticsearch clients reject a successful answer without this header
      res.writeHead(status, { 'content-type': 'application/json', 'x-elastic-product': 'Elasticsearch' });
      res.end('{}');
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise((resolve) => {
      server.close(resolve);
    });
  });

  // GET / through the real clients, so that the check reads the errors they actually throw
  type Ping = (node: string) => () => Promise<unknown>;
  const clients: [string, Ping][] = [
    ['Elasticsearch 8', (node) => () => new Elk8Client({ node, maxRetries: 0 }).info()],
    ['Elasticsearch 9', (node) => () => new Elk9Client({ node, maxRetries: 0 }).info()],
    ['OpenSearch', (node) => () => new OpenClient({ node, maxRetries: 0 }).info()],
  ];

  // The answer is handed back: a forced client reads the engine flavor from it, having skipped the probe
  it.each(clients)('should pass when %s answers, and return its answer', async (_name, ping) => {
    status = 200;
    await expect(checkEngineReachable(ping(baseUrl))).resolves.toBeDefined();
  });

  it.each(clients)('should pass when %s refuses GET /, which proves it answers', async (_name, ping) => {
    status = 403;
    await expect(checkEngineReachable(ping(baseUrl))).resolves.toBeUndefined();
  });

  it.each(clients)('should stop when %s answers with a server error', async (_name, ping) => {
    status = 503;
    await expect(checkEngineReachable(ping(baseUrl))).rejects.toThrow('Search engine seems down');
  });

  it.each(clients)('should stop when %s cannot be reached', async (_name, ping) => {
    await expect(checkEngineReachable(ping('http://127.0.0.1:1'))).rejects.toThrow('Search engine seems down');
  });
});
