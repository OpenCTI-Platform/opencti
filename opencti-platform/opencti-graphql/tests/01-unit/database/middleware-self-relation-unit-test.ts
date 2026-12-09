import { describe, expect, it, vi } from 'vitest';

// middleware.ts pulls in a lot of infrastructure at import time: same stubs as the sibling middleware unit tests.
vi.mock('../../../src/database/engine');
vi.mock('../../../src/database/redis', () => ({ notify: vi.fn(), redisAddDeletions: vi.fn() }));
vi.mock('../../../src/database/cache', () => ({
  getEntitiesMapFromCache: vi.fn(),
  getEntityFromCache: vi.fn(),
}));
vi.mock('../../../src/database/stream/stream-handler', () => ({
  storeCreateEntityEvent: vi.fn(),
  storeCreateRelationEvent: vi.fn(),
  storeDeleteEvent: vi.fn(),
  storeMergeEvent: vi.fn(),
  storeUpdateEvent: vi.fn(),
}));
vi.mock('../../../src/database/file-search', () => ({
  elUpdateRemovedFiles: vi.fn(),
}));
vi.mock('../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));
vi.mock('../../../src/config/conf', async () => {
  const actual = await vi.importActual('../../../src/config/conf');
  return {
    ...(actual as object),
    logApp: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
    extendedErrors: false,
    BUS_TOPICS: {},
  };
});

vi.mock('../../../src/modules/customField/custom-field-validator', () => ({
  transformCustomFieldValueAddInput: vi.fn(async () => []),
}));

import { createRelationRaw } from '../../../src/database/middleware';

const user = { id: 'user-id', effective_confidence_level: { max_confidence: 100 } } as never;

// The pre-check runs before any resolution: a relation whose input names the same element on both ends is a mistake of the input.
describe('createRelationRaw with the same source and target', () => {
  it('should answer a bad user input error carrying its doc code', async () => {
    const input = { fromId: 'malware--same', toId: 'malware--same', relationship_type: 'related-to' };
    await expect(createRelationRaw({} as never, user, input)).rejects.toMatchObject({
      message: 'Relation cant be created with the same source and target',
      extensions: {
        code: 'BAD_USER_INPUT_ERROR',
        data: { http_status: 400, doc_code: 'SELF_REFERENCING_RELATION', from: 'malware--same', relationshipType: 'related-to' },
      },
    });
  });
});
