import '../../../src/modules/index';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  isFeatureEnabled: vi.fn(() => true),
  lockResources: vi.fn(),
  createEntity: vi.fn(),
  mergeEntities: vi.fn(),
  storeLoadByIdWithRefs: vi.fn(),
  fullEntitiesList: vi.fn(),
  internalFindByIds: vi.fn(),
  redisGetChangeTypePendingMerge: vi.fn(),
  redisSetChangeTypePendingMerge: vi.fn(),
  redisDeleteChangeTypePendingMerge: vi.fn(),
  redisPeekChangeTypePendingRules: vi.fn(),
  elRawSearch: vi.fn(),
  elRawUpdateByQuery: vi.fn(),
  elRefreshIndices: vi.fn(),
  elReplace: vi.fn(),
  isModuleActivated: vi.fn(() => Promise.resolve(false)),
  hasPendingWorkflowTransition: vi.fn(() => Promise.resolve(false)),
  cleanupEntityWorkflow: vi.fn(() => Promise.resolve()),
  moveAllFilesFromEntityToAnother: vi.fn(() => Promise.resolve()),
}));

vi.mock('../../../src/config/conf', async () => {
  const actual = await vi.importActual('../../../src/config/conf');
  return {
    ...(actual as object),
    isFeatureEnabled: mocks.isFeatureEnabled,
    logApp: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
  };
});

vi.mock('../../../src/lock/master-lock', () => ({
  lockResources: mocks.lockResources,
}));

vi.mock('../../../src/database/middleware', () => ({
  createEntity: mocks.createEntity,
  deleteElementById: vi.fn(),
  mergeEntities: mocks.mergeEntities,
  mergeRelationsRaw: vi.fn(),
  storeLoadByIdsWithRefs: vi.fn(() => Promise.resolve([])),
  storeLoadByIdWithRefs: mocks.storeLoadByIdWithRefs,
  throwRestrictedEntityExists: vi.fn(),
}));

vi.mock('../../../src/database/middleware-loader', () => ({
  fullEntitiesList: mocks.fullEntitiesList,
  fullRelationsList: vi.fn(() => Promise.resolve([])),
  internalFindByIds: mocks.internalFindByIds,
  topRelationsList: vi.fn(() => Promise.resolve([])),
}));

vi.mock('../../../src/database/redis', () => ({
  redisDeleteChangeTypePendingEvent: vi.fn(),
  redisDeleteChangeTypePendingMerge: mocks.redisDeleteChangeTypePendingMerge,
  redisGetChangeTypePendingEvent: vi.fn(() => Promise.resolve(null)),
  redisGetChangeTypePendingMerge: mocks.redisGetChangeTypePendingMerge,
  redisPeekChangeTypePendingRules: mocks.redisPeekChangeTypePendingRules,
  redisPushChangeTypePendingRules: vi.fn(),
  redisSetChangeTypePendingEvent: vi.fn(),
  redisSetChangeTypePendingMerge: mocks.redisSetChangeTypePendingMerge,
  redisShiftChangeTypePendingRules: vi.fn(),
}));

vi.mock('../../../src/database/engine', () => ({
  elBulk: vi.fn(),
  elRawSearch: mocks.elRawSearch,
  elRawUpdateByQuery: mocks.elRawUpdateByQuery,
  elRefreshIndices: mocks.elRefreshIndices,
  elReplace: mocks.elReplace,
  isImpactedTypeAndSide: vi.fn(() => false),
}));

vi.mock('../../../src/database/cluster-module', () => ({
  isModuleActivated: mocks.isModuleActivated,
}));

vi.mock('../../../src/database/file-storage', () => ({
  moveAllFilesFromEntityToAnother: mocks.moveAllFilesFromEntityToAnother,
}));

vi.mock('../../../src/python/pythonBridge', () => ({}));

vi.mock('../../../src/modules/workflow/domain/workflow-domain', () => ({
  cleanupEntityWorkflow: mocks.cleanupEntityWorkflow,
  hasPendingWorkflowTransition: mocks.hasPendingWorkflowTransition,
}));

import { createDroppedValuesNote, mergeAcrossTypes } from '../../../src/database/change-type';
import { buildRefRelationKey, INPUT_GRANTED_REFS, INPUT_MARKINGS } from '../../../src/schema/general';
import { ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../../src/schema/stixDomainObject';
import { RELATION_GRANTED_TO } from '../../../src/schema/stixRefRelationship';
import { KNOWLEDGE_KNUPDATE_KNMERGE } from '../../../src/utils/access';
import type { BasicStoreEntity, StoreEntity } from '../../../src/types/store';
import type { AuthContext, AuthUser } from '../../../src/types/user';

const context = { tracing: undefined, source: 'test' } as unknown as AuthContext;
const user = {
  id: 'user-1',
  user_email: 'analyst@test.local',
  capabilities: [{ name: KNOWLEDGE_KNUPDATE_KNMERGE }],
  effective_confidence_level: { max_confidence: 100, overrides: [] },
  groups: [],
  organizations: [],
  allowed_marking: [],
  origin: {},
} as unknown as AuthUser;

const makeMalware = (overrides: Record<string, unknown> = {}) => ({
  internal_id: 'malware-1',
  standard_id: 'malware--11111111-1111-4111-8111-111111111111',
  entity_type: ENTITY_TYPE_MALWARE,
  name: 'Mimikatz',
  _index: 'opencti_stix_domain_objects-000001',
  i_aliases_ids: ['malware-alias-1'],
  [INPUT_MARKINGS]: [],
  [INPUT_GRANTED_REFS]: [],
  ...overrides,
}) as unknown as StoreEntity;

const makeTool = (overrides: Record<string, unknown> = {}) => ({
  internal_id: 'tool-1',
  standard_id: 'tool--22222222-2222-4222-8222-222222222222',
  entity_type: ENTITY_TYPE_TOOL,
  name: 'Mimikatz',
  _index: 'opencti_stix_domain_objects-000001',
  i_aliases_ids: ['tool-alias-1'],
  [INPUT_MARKINGS]: [],
  [INPUT_GRANTED_REFS]: [],
  ...overrides,
}) as unknown as BasicStoreEntity;

describe('RFC-OCTI-0013/TST-006 Cross-type merge unit guards', () => {
  const unlock = vi.fn(() => Promise.resolve());

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.isFeatureEnabled.mockReturnValue(true);
    mocks.lockResources.mockResolvedValue({ signal: new AbortController().signal, unlock });
    mocks.redisPeekChangeTypePendingRules.mockResolvedValue(null);
    mocks.elRawSearch.mockResolvedValue({ aggregations: { relationship_types: { buckets: [] } }, hits: { total: { value: 0 } } });
    mocks.elRawUpdateByQuery.mockResolvedValue({});
    mocks.elRefreshIndices.mockResolvedValue({});
    mocks.elReplace.mockResolvedValue({});
  });

  describe('createDroppedValuesNote (multi-audience merge retry)', () => {
    it('reuses an existing shared note and still creates missing restricted-audience notes', async () => {
      const entity = makeMalware({ [INPUT_GRANTED_REFS]: [{ internal_id: 'org-a' }, { internal_id: 'org-b' }] });
      const survivor = makeTool();
      const abstract = 'Values from absorbed Malware Mimikatz';
      const sharedContent = [
        'Malware `Mimikatz` merged into Tool `Mimikatz`. Tool has no field for these values:',
        '',
        '| Field | Value |',
        '|---|---|',
        '| Malware types | trojan |',
      ].join('\n');
      const existingSharedNote = {
        internal_id: 'note-shared',
        attribute_abstract: abstract,
        content: sharedContent,
        [buildRefRelationKey(RELATION_GRANTED_TO)]: ['org-b', 'org-a'],
      };
      mocks.fullEntitiesList.mockResolvedValue([existingSharedNote]);
      mocks.createEntity.mockResolvedValue({ internal_id: 'note-restricted' });

      const notes = await createDroppedValuesNote(context, entity, ENTITY_TYPE_TOOL, {
        values: [
          { name: 'malware_types', label: 'Malware types', kind: 'attribute', display: 'trojan' },
          { name: 'samples', label: 'Samples', kind: 'ref', display: 'secret.exe', organizationIds: ['org-a'], markingIds: ['marking-1'] },
        ],
        attributeNames: ['malware_types'],
        keptCustomFieldValues: [],
        hasDroppedCustomFields: false,
      }, survivor);

      expect(notes.map((n) => n.internal_id)).toEqual(['note-shared', 'note-restricted']);
      expect(mocks.createEntity).toHaveBeenCalledTimes(1);
      expect(mocks.createEntity).toHaveBeenCalledWith(
        context,
        expect.anything(),
        expect.objectContaining({
          attribute_abstract: abstract,
          objectOrganization: ['org-a'],
          objectMarking: ['marking-1'],
        }),
        'Note',
      );
    });
  });

  describe('mergeAcrossTypes (post-lock concurrency checks)', () => {
    it('throws a functional error instead of crashing if the source was deleted while waiting for the lock', async () => {
      const malware = makeMalware() as unknown as BasicStoreEntity;
      const tool = makeTool();
      mocks.internalFindByIds.mockResolvedValue([tool, malware]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      // Source is gone once the lock is acquired (a concurrent merge completed)
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (id === tool.internal_id ? tool : null));

      await expect(mergeAcrossTypes(context, user, tool.internal_id, [malware.internal_id]))
        .rejects.toMatchObject({
          message: 'Cannot access all entities for merging',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(unlock).toHaveBeenCalledTimes(1);
    });

    it('throws a functional error if the survivor changed type while waiting for the lock', async () => {
      const malware = makeMalware() as unknown as BasicStoreEntity;
      const tool = makeTool();
      mocks.internalFindByIds.mockResolvedValue([tool, malware]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? { ...tool, entity_type: ENTITY_TYPE_MALWARE } : malware
      ));

      await expect(mergeAcrossTypes(context, user, tool.internal_id, [malware.internal_id]))
        .rejects.toMatchObject({
          message: 'The type of the entity changed in the meantime',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(unlock).toHaveBeenCalledTimes(1);
    });

    it('re-reads pending merge state after acquiring the lock so a concurrent run is resumed without overwriting original', async () => {
      const malware = makeMalware();
      const retypedMalware = { ...malware, entity_type: ENTITY_TYPE_TOOL };
      const tool = makeTool();
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        // Inside changeEntityType -> checkChangeTypeExecution
        .mockResolvedValueOnce([retypedMalware]);
      // Before lock: null. After lock: another run wrote the pending record and already retyped the source
      mocks.redisGetChangeTypePendingMerge
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce({ targetId: tool.internal_id, original: malware });
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? tool : retypedMalware
      ));
      mocks.mergeEntities.mockResolvedValue(tool);

      const merged = await mergeAcrossTypes(context, user, tool.internal_id, [malware.internal_id]);

      expect(merged).toEqual(tool);
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(mocks.mergeEntities).toHaveBeenCalledWith(
        context,
        user,
        tool.internal_id,
        [malware.internal_id],
        expect.objectContaining({ eventSources: [malware] }),
      );
      expect(mocks.redisDeleteChangeTypePendingMerge).toHaveBeenCalledWith(malware.internal_id);
      expect(unlock).toHaveBeenCalledTimes(1);
    });
  });
});
