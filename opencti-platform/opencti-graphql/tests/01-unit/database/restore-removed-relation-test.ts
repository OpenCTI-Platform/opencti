import { beforeEach, describe, expect, it, vi } from 'vitest';
import '../../../src/modules/index';
import { restoreDelete } from '../../../src/modules/deleteOperation/deleteOperation-domain';
import { elDeleteElements, elDeleteInstances, elFindByIds } from '../../../src/database/engine';
import { createRelation, getExistingRelations } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';

vi.mock('../../../src/database/engine', async (importOriginal) => ({
  ...await importOriginal<any>(),
  elFindByIds: vi.fn(),
  elDeleteElements: vi.fn(),
  elDeleteInstances: vi.fn(),
}));
vi.mock('../../../src/database/middleware', async (importOriginal) => ({
  ...await importOriginal<any>(),
  createRelation: vi.fn(),
  getExistingRelations: vi.fn(),
}));
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({ ...await importOriginal<any>(), storeLoadById: vi.fn() }));
vi.mock('../../../src/lock/master-lock', async (importOriginal) => ({
  ...await importOriginal<any>(),
  lockResources: vi.fn(async () => ({ unlock: vi.fn() })),
}));
vi.mock('../../../src/utils/confidence-level', async (importOriginal) => ({
  ...await importOriginal<any>(),
  controlUserConfidenceAgainstElement: vi.fn(),
}));
vi.mock('../../../src/utils/access', async (importOriginal) => ({
  ...await importOriginal<any>(),
  controlUserRestrictDeleteAgainstElement: vi.fn(),
}));

const NOT_SUPPORTED_MESSAGE = 'Cannot restore: this relationship is no more supported by the platform since it does not exist in STIX';

const givenRelationshipInTrash = (fromType: string, relationshipType: string, toType: string) => {
  const relationship = {
    id: 'rel', internal_id: 'rel', entity_type: relationshipType, relationship_type: relationshipType, fromId: 'from', fromType, toId: 'to', toType,
  };
  vi.mocked(storeLoadById).mockResolvedValue({
    id: 'operation', main_entity_id: 'rel', main_entity_type: relationshipType, deleted_elements: [{ id: 'rel' }],
  } as any);
  vi.mocked(elFindByIds).mockImplementation(async (_context, _user, ids) => {
    return (ids.includes('rel') ? [relationship] : [{ id: 'from' }, { id: 'to' }]) as any;
  });
};
const restore = () => restoreDelete({} as any, {} as any, 'operation');

describe('Restore from the trash of relationships', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getExistingRelations).mockResolvedValue([]);
    vi.mocked(createRelation).mockResolvedValue({ id: 'rel' } as any);
  });

  it('should refuse "Intrusion Set attributed to Campaign" with a message explaining why', async () => {
    givenRelationshipInTrash('Intrusion-Set', 'attributed-to', 'Campaign');

    await expect(restore()).rejects.toThrowError(NOT_SUPPORTED_MESSAGE);

    // Nothing is restored, and the relationship stays visible in the trash
    expect(createRelation).not.toHaveBeenCalled();
    expect(elDeleteInstances).not.toHaveBeenCalled();
    expect(elDeleteElements).not.toHaveBeenCalled();
  });

  it.each([
    ['Campaign', 'attributed-to', 'Intrusion-Set'],
    ['Intrusion-Set', 'attributed-to', 'Threat-Actor-Group'],
    ['Incident', 'attributed-to', 'Campaign'],
    ['Intrusion-Set', 'related-to', 'Campaign'],
  ])('should still restore %s %s %s', async (fromType, relationshipType, toType) => {
    givenRelationshipInTrash(fromType, relationshipType, toType);

    await expect(restore()).resolves.toBe('rel');

    expect(createRelation).toHaveBeenCalledTimes(1);
    expect(elDeleteInstances).toHaveBeenCalledTimes(1);
  });
});
