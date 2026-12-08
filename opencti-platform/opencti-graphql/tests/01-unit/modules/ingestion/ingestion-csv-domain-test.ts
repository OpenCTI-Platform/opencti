import { once } from 'node:events';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { readCsvLines, resolveCsvMapperParsed, testCsvIngestionMapping } from '../../../../src/modules/ingestion/ingestion-csv-domain';
import { MAX_CONCURRENT_FEED_TESTS } from '../../../../src/modules/ingestion/ingestion-common';
import { getCsvTestObjects } from '../../../../src/parser/csv-bundler';
import { CONTENT_LENGTH_EXCEEDED_ERROR_CODE } from '../../../../src/utils/http-client';
import { findById as findCsvMapperById } from '../../../../src/modules/internal/csvMapper/csvMapper-domain';
import { IngestionAuthType, type IngestionCsvAddInput, IngestionCsvMapperType } from '../../../../src/generated/graphql';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/modules/internal/csvMapper/csvMapper-domain', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/modules/internal/csvMapper/csvMapper-domain')>();
  return { ...original, findById: vi.fn() };
});

vi.mock('../../../../src/parser/csv-bundler', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/parser/csv-bundler')>();
  return { ...original, getCsvTestObjects: vi.fn() };
});

vi.mock('../../../../src/modules/ingestion/ingestion-common', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/modules/ingestion/ingestion-common')>();
  return { ...original, decryptIngestionCredential: vi.fn(async (value: string | undefined | null) => value) };
});

const context = {} as AuthContext;
const user = { id: 'user--1' } as AuthUser;
const representations = [{ id: 'representation-1', type: 'entity', target: { entity_type: 'City' }, attributes: [] }];

describe('ingestion-csv-domain: resolveCsvMapperParsed', () => {
  it('should parse an inline mapper', async () => {
    const mapper = { name: 'inline mapper', has_header: true, separator: ';', representations };

    const parsed = await resolveCsvMapperParsed(context, user, { csv_mapper_type: IngestionCsvMapperType.Inline, csv_mapper: JSON.stringify(mapper) });

    expect(parsed).toEqual(mapper);
    expect(findCsvMapperById).not.toHaveBeenCalled();
  });

  it('should load a referenced mapper and parse its stringified representations', async () => {
    vi.mocked(findCsvMapperById).mockResolvedValue({ name: 'stored mapper', has_header: false, separator: ',', representations: JSON.stringify(representations) } as any);

    const parsed = await resolveCsvMapperParsed(context, user, { csv_mapper_type: IngestionCsvMapperType.Id, csv_mapper_id: 'mapper-id' });

    expect(findCsvMapperById).toHaveBeenCalledWith(context, user, 'mapper-id');
    expect(parsed).toEqual({ name: 'stored mapper', has_header: false, separator: ',', representations });
  });
});

describe('ingestion-csv-domain: readCsvLines', () => {
  const keepNonEmpty = (line: string) => !!line;
  const keepUncommented = (line: string) => !line.startsWith('#');
  // Lines of the whole body, as read by a CSV feed
  const expectedLines = (body: string, keepLine: (line: string) => boolean, limit: number) => body.split(/\r?\n/).filter(keepLine).slice(0, limit);

  it('should read the same lines as the whole body, wherever the chunks are cut', async () => {
    const body = 'header;é\r\n# comment\r\n\r\nvalue1;日本\nvalue2;x\r\r\nvalue3\r\n';
    const bytes = Buffer.from(body);
    for (let cut = 0; cut <= bytes.length; cut += 1) {
      for (const keepLine of [keepNonEmpty, keepUncommented]) {
        for (const limit of [1, 3, 10]) {
          const chunks = [bytes.subarray(0, cut), bytes.subarray(cut)];

          const lines = await readCsvLines(Readable.from(chunks), keepLine, limit, 1000);

          expect(lines, `cut at ${cut}, limit ${limit}`).toEqual(expectedLines(body, keepLine, limit));
        }
      }
    }
  });

  it('should read the same lines as the whole body when it arrives byte by byte', async () => {
    const body = 'a\r\nb\r\r\nc\n\nd é\re';
    const chunks = [...Buffer.from(body)].map((byte) => Buffer.from([byte]));

    const lines = await readCsvLines(Readable.from(chunks), keepUncommented, 10, 1000);

    expect(lines).toEqual(expectedLines(body, keepUncommented, 10));
  });

  it('should stop reading once enough lines are read', async () => {
    const body = new Readable({ read: () => undefined });
    body.push('line1\nline2\nline3\n');

    const lines = await readCsvLines(body, keepNonEmpty, 2, 1000);

    expect(lines).toEqual(['line1', 'line2']);
    expect(body.destroyed).toBe(true);
  });

  it('should reject a body larger than the limit before enough lines are read', async () => {
    const body = Readable.from([Buffer.from('a'.repeat(600)), Buffer.from('b'.repeat(600))]);

    await expect(readCsvLines(body, keepNonEmpty, 10, 1000)).rejects.toMatchObject({ code: CONTENT_LENGTH_EXCEEDED_ERROR_CODE });
    expect(body.destroyed).toBe(true);
  });
});

describe('ingestion-csv-domain: testCsvIngestionMapping', () => {
  let server: http.Server;
  let uri: string;

  beforeAll(async () => {
    server = http.createServer((_req, res) => res.writeHead(200, { 'Content-Type': 'text/csv' }).end('name\nParis\n'));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    uri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/feed.csv`;
  });

  afterAll(() => {
    server.close();
  });

  it('should hold the test slot until the downloaded lines are mapped', async () => {
    const mapper = { name: 'inline mapper', has_header: true, separator: ',', representations };
    const input = {
      name: 'feed test',
      uri,
      authentication_type: IngestionAuthType.None,
      csv_mapper_type: IngestionCsvMapperType.Inline,
      csv_mapper: JSON.stringify(mapper),
    } as IngestionCsvAddInput;
    const releases: (() => void)[] = [];
    const blockedMapping = () => new Promise<[]>((resolve) => {
      releases.push(() => resolve([]));
    });
    // Only the first tests are kept in their mapping step, any other one maps at once
    vi.mocked(getCsvTestObjects).mockResolvedValue([]);
    for (let i = 0; i < MAX_CONCURRENT_FEED_TESTS; i += 1) {
      vi.mocked(getCsvTestObjects).mockImplementationOnce(blockedMapping);
    }

    const users = Array.from({ length: MAX_CONCURRENT_FEED_TESTS + 1 }, (_, index) => ({ id: `user--${index}` }) as AuthUser);
    const mapping = users.slice(0, MAX_CONCURRENT_FEED_TESTS).map((testUser) => testCsvIngestionMapping(context, testUser, input));
    await vi.waitFor(() => expect(getCsvTestObjects).toHaveBeenCalledTimes(MAX_CONCURRENT_FEED_TESTS));

    await expect(testCsvIngestionMapping(context, users[MAX_CONCURRENT_FEED_TESTS], input)).rejects.toThrow('Too many feed tests are running, try again in a moment');
    releases.forEach((release) => release());
    await Promise.all(mapping);
    expect(vi.mocked(getCsvTestObjects).mock.calls[0][1]).toEqual(['Paris']);

    await expect(testCsvIngestionMapping(context, user, input)).resolves.toMatchObject({ nbEntities: 0, nbRelationships: 0 });
  });
});
