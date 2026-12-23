import '../../../src/modules/index';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  isFeatureEnabled: vi.fn(() => true),
  lockResources: vi.fn(),
  createEntity: vi.fn(),
  mergeEntities: vi.fn(),
  mergeRelationsRaw: vi.fn(),
  storeLoadByIdWithRefs: vi.fn(),
  fullEntitiesList: vi.fn(),
  fullRelationsList: vi.fn(),
  internalFindByIds: vi.fn(),
  topRelationsList: vi.fn(),
  redisGetChangeTypePendingMerge: vi.fn(),
  redisSetChangeTypePendingMerge: vi.fn(),
  redisDeleteChangeTypePendingMerge: vi.fn(),
  redisPeekChangeTypePendingRules: vi.fn(),
  redisPushChangeTypePendingRules: vi.fn(),
  redisShiftChangeTypePendingRules: vi.fn(),
  elBulk: vi.fn(),
  elRawSearch: vi.fn(),
  elRawUpdateByQuery: vi.fn(),
  elRefreshIndices: vi.fn(),
  elReplace: vi.fn(),
  isModuleActivated: vi.fn(() => Promise.resolve(false)),
  hasPendingWorkflowTransition: vi.fn(() => Promise.resolve(false)),
  cleanupEntityWorkflow: vi.fn(() => Promise.resolve()),
  moveAllFilesFromEntityToAnother: vi.fn(() => Promise.resolve()),
  applyRulesOnRelations: vi.fn(() => Promise.resolve()),
  cleanupInferencesOfDependencies: vi.fn(() => Promise.resolve()),
  rulesCleanHandler: vi.fn(() => Promise.resolve()),
  rulesImpactedByEndTypeChange: vi.fn(() => ({ toClean: [], toApply: [] })),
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
  mergeRelationsRaw: mocks.mergeRelationsRaw,
  storeLoadByIdsWithRefs: vi.fn(() => Promise.resolve([])),
  storeLoadByIdWithRefs: mocks.storeLoadByIdWithRefs,
  throwRestrictedEntityExists: vi.fn(),
}));

vi.mock('../../../src/database/middleware-loader', () => ({
  fullEntitiesList: mocks.fullEntitiesList,
  fullRelationsList: mocks.fullRelationsList,
  internalFindByIds: mocks.internalFindByIds,
  topRelationsList: mocks.topRelationsList,
}));

vi.mock('../../../src/database/redis', () => ({
  redisDeleteChangeTypePendingEvent: vi.fn(),
  redisDeleteChangeTypePendingMerge: mocks.redisDeleteChangeTypePendingMerge,
  redisGetChangeTypePendingEvent: vi.fn(() => Promise.resolve(null)),
  redisGetChangeTypePendingMerge: mocks.redisGetChangeTypePendingMerge,
  redisPeekChangeTypePendingRules: mocks.redisPeekChangeTypePendingRules,
  redisPushChangeTypePendingRules: mocks.redisPushChangeTypePendingRules,
  redisSetChangeTypePendingEvent: vi.fn(),
  redisSetChangeTypePendingMerge: mocks.redisSetChangeTypePendingMerge,
  redisShiftChangeTypePendingRules: mocks.redisShiftChangeTypePendingRules,
}));

vi.mock('../../../src/database/engine', () => ({
  elBulk: mocks.elBulk,
  elRawSearch: mocks.elRawSearch,
  elRawUpdateByQuery: mocks.elRawUpdateByQuery,
  elRefreshIndices: mocks.elRefreshIndices,
  elReplace: mocks.elReplace,
  isImpactedTypeAndSide: vi.fn(() => false),
}));

vi.mock('../../../src/manager/ruleManager', () => ({
  applyRulesOnRelations: mocks.applyRulesOnRelations,
  cleanupInferencesOfDependencies: mocks.cleanupInferencesOfDependencies,
  rulesCleanHandler: mocks.rulesCleanHandler,
  rulesImpactedByEndTypeChange: mocks.rulesImpactedByEndTypeChange,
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

vi.mock('../../../src/modules/customField/custom-field-cache', () => ({
  getCustomFieldDefinitions: vi.fn(() => Promise.resolve([])),
  isCustomFieldDefinitionOfEntityType: vi.fn(() => false),
}));

import { checkTypeConversion, createDroppedValuesNote, mergeAcrossTypes } from '../../../src/database/change-type';
import { previewMerge } from '../../../src/database/change-type-preview';
import { READ_INDEX_STIX_CORE_RELATIONSHIPS } from '../../../src/database/utils';
import { buildRefRelationKey, INPUT_GRANTED_REFS, INPUT_MARKINGS } from '../../../src/schema/general';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_TOOL } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../../../src/modules/threatActorIndividual/threatActorIndividual-types';
import { RELATION_EMPLOYED_BY, RELATION_USES } from '../../../src/schema/stixCoreRelationship';
import { RELATION_GRANTED_TO } from '../../../src/schema/stixRefRelationship';
import { KNOWLEDGE_KNUPDATE_KNMERGE } from '../../../src/utils/access';
import type { RuleRuntime } from '../../../src/types/rules';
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
    mocks.fullRelationsList.mockResolvedValue([]);
    mocks.topRelationsList.mockResolvedValue([]);
    mocks.redisPeekChangeTypePendingRules.mockResolvedValue(null);
    mocks.elBulk.mockResolvedValue({});
    mocks.elRawSearch.mockResolvedValue({ aggregations: { relationship_types: { buckets: [] } }, hits: { total: { value: 0 }, hits: [] } });
    mocks.elRawUpdateByQuery.mockResolvedValue({});
    mocks.elRefreshIndices.mockResolvedValue({});
    mocks.elReplace.mockResolvedValue({});
    mocks.rulesImpactedByEndTypeChange.mockReturnValue({ toClean: [], toApply: [] });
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
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        .mockResolvedValueOnce([tool]);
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
        // Survivor access recheck under lock
        .mockResolvedValueOnce([tool])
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
        expect.objectContaining({ eventSources: [malware], preserveDateDistinctCoreRelations: true }),
      );
      expect(mocks.redisDeleteChangeTypePendingMerge).toHaveBeenCalledWith(malware.internal_id);
      expect(unlock).toHaveBeenCalledTimes(1);
    });

    it('rejects under the lock if survivor access was revoked before any write occurs', async () => {
      const malware = makeMalware() as unknown as BasicStoreEntity;
      const tool = makeTool();
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        // Access revoked under lock
        .mockResolvedValueOnce([]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? tool : malware
      ));

      await expect(mergeAcrossTypes(context, user, tool.internal_id, [malware.internal_id]))
        .rejects.toMatchObject({
          message: 'Cannot access all entities for merging',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(mocks.elReplace).not.toHaveBeenCalled();
      expect(unlock).toHaveBeenCalledTimes(1);
    });

    it('rejects under the lock if survivor confidence increased above the user limit before any write occurs', async () => {
      const limitedUser = {
        ...user,
        effective_confidence_level: { max_confidence: 60, overrides: [] },
      } as unknown as AuthUser;
      const malware = makeMalware({ confidence: 50 }) as unknown as BasicStoreEntity;
      const tool = makeTool({ confidence: 50 });
      const raisedTool = makeTool({ confidence: 90 });
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        .mockResolvedValueOnce([raisedTool]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? raisedTool : malware
      ));

      await expect(mergeAcrossTypes(context, limitedUser, tool.internal_id, [malware.internal_id]))
        .rejects.toMatchObject({
          message: 'User effective max confidence level is insufficient to update this element',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(mocks.elReplace).not.toHaveBeenCalled();
      expect(unlock).toHaveBeenCalledTimes(1);
    });

    it('checks source confidence against the destination type override before retyping', async () => {
      const overrideUser = {
        ...user,
        effective_confidence_level: {
          max_confidence: 100,
          overrides: [{ entity_type: ENTITY_TYPE_TOOL, max_confidence: 50 }],
        },
      } as unknown as AuthUser;
      const malware = makeMalware({ confidence: 80 }) as unknown as BasicStoreEntity;
      const tool = makeTool({ confidence: 40 });
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        .mockResolvedValueOnce([tool]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? tool : malware
      ));

      await expect(mergeAcrossTypes(context, overrideUser, tool.internal_id, [malware.internal_id]))
        .rejects.toMatchObject({
          message: 'User effective max confidence level is insufficient to update this element',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
      expect(mocks.redisSetChangeTypePendingMerge).not.toHaveBeenCalled();
      expect(mocks.elReplace).not.toHaveBeenCalled();
      expect(unlock).toHaveBeenCalledTimes(1);

      // Same check holds in checkTypeConversion (used by stixDomainObjectChangeType before task creation)
      mocks.internalFindByIds.mockResolvedValueOnce([malware]);
      await expect(checkTypeConversion(context, overrideUser, malware, ENTITY_TYPE_TOOL))
        .rejects.toMatchObject({
          message: 'User effective max confidence level is insufficient to update this element',
          extensions: { code: 'FUNCTIONAL_ERROR' },
        });
    });

    it('rejects when queued expectedTypes no longer match the source or survivor type, while allowing partial merge resume', async () => {
      const group = makeMalware({ internal_id: 'group-1', entity_type: ENTITY_TYPE_THREAT_ACTOR_GROUP }) as unknown as BasicStoreEntity;
      const intrusionSet = makeTool({ internal_id: 'iset-1', entity_type: ENTITY_TYPE_INTRUSION_SET });
      mocks.internalFindByIds.mockResolvedValueOnce([intrusionSet, group]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValueOnce(null);

      // Source changed from Individual to Group while task was queued
      await expect(mergeAcrossTypes(context, user, intrusionSet.internal_id, [group.internal_id], undefined, {
        expectedTypes: { fromType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, toType: ENTITY_TYPE_INTRUSION_SET },
      })).rejects.toMatchObject({
        message: 'The type of the entity changed in the meantime',
        extensions: { code: 'FUNCTIONAL_ERROR' },
      });
      expect(mocks.lockResources).not.toHaveBeenCalled();

      // Resuming a recorded partial merge with matching original type succeeds even though source already has toType
      const originalMalware = makeMalware();
      const retypedMalware = { ...originalMalware, entity_type: ENTITY_TYPE_TOOL };
      const tool = makeTool();
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, retypedMalware])
        .mockResolvedValueOnce([tool])
        .mockResolvedValueOnce([retypedMalware]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue({ targetId: tool.internal_id, original: originalMalware });
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? tool : retypedMalware
      ));
      mocks.mergeEntities.mockResolvedValue(tool);

      const merged = await mergeAcrossTypes(context, user, tool.internal_id, [originalMalware.internal_id], undefined, {
        expectedTypes: { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL },
      });
      expect(merged).toEqual(tool);
    });

    it('restricts combineWithSurvivor scan to direct core relationships so inferred relations are skipped', async () => {
      const malware = makeMalware();
      const tool = makeTool();
      mocks.internalFindByIds
        .mockResolvedValueOnce([tool, malware])
        .mockResolvedValueOnce([tool])
        .mockResolvedValueOnce([malware]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === tool.internal_id ? tool : malware
      ));
      // One kept "uses" group triggers combineWithSurvivor
      mocks.elRawSearch.mockResolvedValueOnce({
        aggregations: {
          relationship_types: {
            buckets: [{
              key: RELATION_USES,
              connections: {
                other_end: {
                  roles: {
                    buckets: [{
                      key: `${RELATION_USES}_to`,
                      types: { buckets: [{ key: 'attack-pattern', relations: { doc_count: 1 } }] },
                    }],
                  },
                },
              },
            }],
          },
        },
      }).mockResolvedValue({ hits: { total: { value: 0 }, hits: [] } });
      mocks.mergeEntities.mockResolvedValue(tool);

      await mergeAcrossTypes(context, user, tool.internal_id, [malware.internal_id]);

      expect(mocks.fullRelationsList).toHaveBeenCalledWith(
        context,
        expect.anything(),
        RELATION_USES,
        expect.objectContaining({
          fromOrToId: malware.internal_id,
          indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS],
        }),
      );
    });

    it('queues rules for converted relations and drains them after mergeEntities and lock release', async () => {
      const individual = makeMalware({ internal_id: 'indiv-1', entity_type: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL });
      const intrusionSet = makeTool({ internal_id: 'iset-1', entity_type: ENTITY_TYPE_INTRUSION_SET });
      const mockRule = { id: 'attribution_use' } as unknown as RuleRuntime;
      const callOrder: string[] = [];

      const pendingRulesQueue: Array<{ ids: string[]; ruleIds: string[] }> = [];
      mocks.redisPushChangeTypePendingRules.mockImplementation(async (_id: string, entry: { ids: string[]; ruleIds: string[] }) => {
        pendingRulesQueue.push(entry);
        callOrder.push('queueRules');
      });
      mocks.redisPeekChangeTypePendingRules.mockImplementation(async () => pendingRulesQueue[0] ?? null);
      mocks.redisShiftChangeTypePendingRules.mockImplementation(async () => pendingRulesQueue.shift() ?? null);
      mocks.mergeEntities.mockImplementation(async () => {
        callOrder.push('mergeEntities');
        return intrusionSet;
      });
      unlock.mockImplementation(async () => {
        callOrder.push('unlock');
      });
      mocks.applyRulesOnRelations.mockImplementation(async () => {
        callOrder.push('applyRulesOnRelations');
      });

      mocks.internalFindByIds
        .mockResolvedValueOnce([intrusionSet, individual])
        .mockResolvedValueOnce([intrusionSet])
        .mockResolvedValueOnce([individual])
        // Inside convertRelationsPage -> others lookup
        .mockResolvedValueOnce([{ internal_id: 'group-1', standard_id: 'threat-actor--33333333-3333-4333-8333-333333333333', entity_type: ENTITY_TYPE_THREAT_ACTOR_GROUP }]);
      mocks.redisGetChangeTypePendingMerge.mockResolvedValue(null);
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (
        id === intrusionSet.internal_id ? intrusionSet : individual
      ));
      // computeRelationGroups (direct): Individual --employed-by--> Threat-Actor-Group -> converts to attributed-to
      mocks.elRawSearch
        .mockResolvedValueOnce({
          aggregations: {
            relationship_types: {
              buckets: [{
                key: RELATION_EMPLOYED_BY,
                connections: {
                  other_end: {
                    roles: {
                      buckets: [{
                        key: `${RELATION_EMPLOYED_BY}_to`,
                        types: { buckets: [{ key: 'threat-actor-group', relations: { doc_count: 1 } }] },
                      }],
                    },
                  },
                },
              }],
            },
          },
        })
        // computeRelationGroups (inferred) in cleanInferencesBeforeRetype
        .mockResolvedValueOnce({ aggregations: { relationship_types: { buckets: [] } } })
        // updateConnectionsTypes check + findExistingRelations + findRemainingPairs
        .mockResolvedValue({ hits: { total: { value: 0 }, hits: [] }, aggregations: { connections: { ids: { buckets: [] } } } });
      // processGroup returns 1 relation to convert, then empty
      mocks.topRelationsList
        .mockResolvedValueOnce([{
          internal_id: 'rel-employed-1',
          standard_id: 'relationship--44444444-4444-4444-8444-444444444444',
          entity_type: RELATION_EMPLOYED_BY,
          relationship_type: RELATION_EMPLOYED_BY,
          fromId: individual.internal_id,
          fromType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL,
          toId: 'group-1',
          toType: ENTITY_TYPE_THREAT_ACTOR_GROUP,
          _index: READ_INDEX_STIX_CORE_RELATIONSHIPS,
        }])
        .mockResolvedValueOnce([]);

      await mergeAcrossTypes(context, user, intrusionSet.internal_id, [individual.internal_id], undefined, { rules: [mockRule] });

      expect(mocks.applyRulesOnRelations).toHaveBeenCalledWith(['rel-employed-1'], [mockRule], expect.any(Function));
      expect(callOrder.indexOf('queueRules')).toBeLessThan(callOrder.indexOf('mergeEntities'));
      expect(callOrder.indexOf('mergeEntities')).toBeLessThan(callOrder.indexOf('unlock'));
      expect(callOrder.indexOf('unlock')).toBeLessThan(callOrder.indexOf('applyRulesOnRelations'));
    });
  });

  describe('previewMerge (refused for the same reasons as the merge)', () => {
    const preview = (previewUser: AuthUser, malware: StoreEntity) => {
      const tool = makeTool({ confidence: 40 });
      mocks.storeLoadByIdWithRefs.mockImplementation(async (_ctx, _u, id: string) => (id === tool.internal_id ? tool : malware));
      mocks.internalFindByIds.mockResolvedValueOnce([malware]);
      return previewMerge(context, previewUser, tool.internal_id, malware.internal_id);
    };

    it('refuses a source above the confidence the user has under the new type', async () => {
      const overrideUser = {
        ...user,
        effective_confidence_level: { max_confidence: 100, overrides: [{ entity_type: ENTITY_TYPE_TOOL, max_confidence: 50 }] },
      } as unknown as AuthUser;
      await expect(preview(overrideUser, makeMalware({ confidence: 80 }))).rejects.toMatchObject({
        extensions: { data: { doc_code: 'INSUFFICIENT_CONFIDENCE_LEVEL' } },
      });
    });

    it('refuses a source with a workflow transition running', async () => {
      mocks.hasPendingWorkflowTransition.mockResolvedValueOnce(true);
      await expect(preview(user, makeMalware({ confidence: 80 }))).rejects.toMatchObject({
        extensions: { data: { doc_code: 'CHANGE_TYPE_WORKFLOW_PENDING' } },
      });
    });
  });
});
