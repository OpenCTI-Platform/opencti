import { describe, expect, it, vi } from 'vitest';
import { ChunkCaptureClient, normalizedDocuments } from '../../../src/intake/chunk-capture/capture-client';
import type { ImportClient } from '../../../src/intake/stix-import/types';

// A captured mutation keeps its document as one line, its words separated by one space: the text the
// worker's chunks carry (chunk_transport.py)

const reads: ImportClient = { query: async () => ({}) };
const DOCUMENT = `
  mutation MalwareAdd($input: MalwareAddInput!) {
    malwareAdd(input: $input)   {
      id
    }
  }
`;
const NORMALIZED = 'mutation MalwareAdd($input: MalwareAddInput!) { malwareAdd(input: $input) { id } }';

describe('Chunk capture client', () => {
  it('should capture the normalized text of each mutation, remembered for a bounded number of documents (task 0050 lead 42)', async () => {
    normalizedDocuments.clear();
    const client = new ChunkCaptureClient(reads);
    await client.query(DOCUMENT, { input: { stix_id: 'malware--1' } });
    expect(normalizedDocuments.get(DOCUMENT)).toBe(NORMALIZED);
    // A document already seen is not normalized again
    const set = vi.spyOn(normalizedDocuments, 'set');
    try {
      await client.query(DOCUMENT, { input: { stix_id: 'malware--2' } });
      expect(set).not.toHaveBeenCalled();
    } finally {
      set.mockRestore();
    }
    expect(normalizedDocuments.size).toBe(1);
    for (let index = 0; index < 300; index += 1) {
      await client.query(`mutation  Add${index}($input: AddInput!)\n{ add${index}(input: $input) { id } }`, { input: { stix_id: `malware--${index}` } });
    }
    expect(normalizedDocuments.size).toBe(200);
    expect(normalizedDocuments.has(DOCUMENT)).toBe(false);
    await client.query(DOCUMENT, { input: { stix_id: 'malware--3' } });
    expect(normalizedDocuments.has(DOCUMENT)).toBe(true);
    const queries = client.operations.map((operation) => operation.query);
    expect([queries[0], queries[1], queries[302]]).toEqual([NORMALIZED, NORMALIZED, NORMALIZED]);
    expect(queries[2]).toBe('mutation Add0($input: AddInput!) { add0(input: $input) { id } }');
    expect(queries[301]).toBe('mutation Add299($input: AddInput!) { add299(input: $input) { id } }');
  });
});
