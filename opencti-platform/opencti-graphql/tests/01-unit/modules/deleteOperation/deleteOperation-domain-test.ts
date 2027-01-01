import { beforeEach, describe, expect, it, vi } from 'vitest';
import '../../../../src/modules/index';
import { elFindByIds } from '../../../../src/database/engine';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { createEntity, createRelation, getExistingEntities } from '../../../../src/database/middleware';
import { restoreDelete } from '../../../../src/modules/deleteOperation/deleteOperation-domain';
import { ENTITY_TYPE_MALWARE } from '../../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../../src/modules/organization/organization-types';
import { RELATION_USES } from '../../../../src/schema/stixCoreRelationship';
import { RELATION_OBJECT } from '../../../../src/schema/stixRefRelationship';
import { RELATION_HAS_WORKFLOW, RELATION_IN_PIR, RELATION_PARTICIPATE_TO } from '../../../../src/schema/internalRelationship';
import { ENTITY_TYPE_DELETE_OPERATION } from '../../../../src/modules/deleteOperation/deleteOperation-types';

vi.mock('../../../../src/database/engine', () => ({
  elFindByIds: vi.fn(),
  elDeleteElements: vi.fn(),
  elDeleteInstances: vi.fn(),
}));

vi.mock('../../../../src/database/middleware-loader', () => ({
  fullEntitiesList: vi.fn(),
  pageEntitiesConnection: vi.fn(),
  storeLoadById: vi.fn(),
}));

vi.mock('../../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  createInferredRelation: vi.fn(),
  createRelation: vi.fn(),
  getExistingEntities: vi.fn(),
  getExistingRelations: vi.fn(),
}));

vi.mock('../../../../src/lock/master-lock', () => ({
  lockResources: vi.fn().mockResolvedValue({ unlock: vi.fn() }),
}));

vi.mock('../../../../src/database/file-search', () => ({
  elUpdateRemovedFiles: vi.fn(),
}));

const context = {} as any;
const user = { id: 'user-id', effective_confidence_level: { max_confidence: 100, overrides: [] }, capabilities: [] } as any;

describe('deleteOperation-domain restoreDelete', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should restore relationships that depend on a relationship listed after them', async () => {
    const malware = { id: 'malware-id', internal_id: 'malware-id', entity_type: ENTITY_TYPE_MALWARE, name: 'malware' };
    const reportRef = { id: 'ref-1', internal_id: 'ref-1', entity_type: RELATION_OBJECT, fromId: 'report-1', toId: 'malware-id' };
    const relationshipRef = { id: 'ref-2', internal_id: 'ref-2', entity_type: RELATION_OBJECT, fromId: 'report-2', toId: 'uses-id' };
    const uses = { id: 'uses-id', internal_id: 'uses-id', entity_type: RELATION_USES, fromId: 'malware-id', toId: 'attack-pattern-id' };
    const deleteOperation = {
      id: 'delete-operation-id',
      entity_type: ENTITY_TYPE_DELETE_OPERATION,
      main_entity_id: 'malware-id',
      main_entity_type: ENTITY_TYPE_MALWARE,
      deleted_elements: [malware, reportRef, relationshipRef, uses].map((element) => ({ id: element.id })),
    };
    vi.mocked(storeLoadById).mockResolvedValue(deleteOperation as any);
    vi.mocked(elFindByIds).mockImplementation(async (_context, _user, ids) => {
      const wanted = ids as string[];
      if (wanted.includes('malware-id')) {
        return [malware, reportRef, relationshipRef, uses] as any;
      }
      return wanted.map((id) => ({ id, internal_id: id, entity_type: 'Report' })) as any;
    });
    vi.mocked(getExistingEntities).mockResolvedValue([]);
    vi.mocked(createEntity).mockResolvedValue({ id: 'malware-id' });
    vi.mocked(createRelation).mockImplementation(async (_context, _user, input: any) => ({ id: input.id }) as any);

    await restoreDelete(context, user, 'delete-operation-id');

    const restoredIds = vi.mocked(createRelation).mock.calls.map(([, , input]) => (input as any).id);
    expect(restoredIds).toEqual(['ref-1', 'uses-id', 'ref-2']);
  });

  it.each([
    [RELATION_IN_PIR, 'pir-id'],
    [RELATION_HAS_WORKFLOW, 'workflow-instance-id'],
  ])('should restore the entity and leave out its %s relationship', async (relationshipType, toId) => {
    const malware = { id: 'malware-id', internal_id: 'malware-id', entity_type: ENTITY_TYPE_MALWARE, name: 'malware' };
    const internalRelationship = { id: 'internal-id', internal_id: 'internal-id', entity_type: relationshipType, fromId: 'malware-id', toId };
    const uses = { id: 'uses-id', internal_id: 'uses-id', entity_type: RELATION_USES, fromId: 'malware-id', toId: 'attack-pattern-id' };
    const deleteOperation = {
      id: 'delete-operation-id',
      entity_type: ENTITY_TYPE_DELETE_OPERATION,
      main_entity_id: 'malware-id',
      main_entity_type: ENTITY_TYPE_MALWARE,
      deleted_elements: [malware, internalRelationship, uses].map((element) => ({ id: element.id })),
    };
    vi.mocked(storeLoadById).mockResolvedValue(deleteOperation as any);
    vi.mocked(elFindByIds).mockImplementation(async (_context, _user, ids) => {
      const wanted = ids as string[];
      if (wanted.includes('malware-id')) {
        return [malware, internalRelationship, uses] as any;
      }
      return wanted.map((id) => ({ id, internal_id: id, entity_type: 'Attack-Pattern' })) as any;
    });
    vi.mocked(getExistingEntities).mockResolvedValue([]);
    vi.mocked(createEntity).mockResolvedValue({ id: 'malware-id' });
    vi.mocked(createRelation).mockImplementation(async (_context, _user, input: any) => ({ id: input.id }) as any);

    await expect(restoreDelete(context, user, 'delete-operation-id')).resolves.toEqual('malware-id');

    const restoredIds = vi.mocked(createRelation).mock.calls.map(([, , input]) => (input as any).id);
    expect(restoredIds).toEqual(['uses-id']);
  });

  it('should reject a cluster holding any other internal relationship instead of reporting a cycle', async () => {
    const organization = { id: 'organization-id', internal_id: 'organization-id', entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION, name: 'organization' };
    const participateTo = { id: 'participate-to-id', internal_id: 'participate-to-id', entity_type: RELATION_PARTICIPATE_TO, fromId: 'user-id', toId: 'organization-id' };
    const deleteOperation = {
      id: 'delete-operation-id',
      entity_type: ENTITY_TYPE_DELETE_OPERATION,
      main_entity_id: 'organization-id',
      main_entity_type: ENTITY_TYPE_IDENTITY_ORGANIZATION,
      deleted_elements: [organization, participateTo].map((element) => ({ id: element.id })),
    };
    vi.mocked(storeLoadById).mockResolvedValue(deleteOperation as any);
    vi.mocked(elFindByIds).mockResolvedValue([organization, participateTo] as any);
    vi.mocked(getExistingEntities).mockResolvedValue([]);

    await expect(restoreDelete(context, user, 'delete-operation-id')).rejects.toThrow(`unsupported element type ${RELATION_PARTICIPATE_TO}`);
    expect(createEntity).not.toHaveBeenCalled();
  });
});
