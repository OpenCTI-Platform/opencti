import { Readable } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import { readCsvLines, resolveCsvMapperParsed } from '../../../../src/modules/ingestion/ingestion-csv-domain';
import { CONTENT_LENGTH_EXCEEDED_ERROR_CODE } from '../../../../src/utils/http-client';
import { findById as findCsvMapperById } from '../../../../src/modules/internal/csvMapper/csvMapper-domain';
import { IngestionCsvMapperType } from '../../../../src/generated/graphql';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

vi.mock('../../../../src/modules/internal/csvMapper/csvMapper-domain', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/modules/internal/csvMapper/csvMapper-domain')>();
  return { ...original, findById: vi.fn() };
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
