import { beforeEach, describe, expect, it, vi } from 'vitest';
import { up } from '../../../src/migrations/1798502400000-delete-intrusion-set-attributed-to-campaign';
import { elDeleteByQueryForMigration } from '../../../src/database/engine';
import { deleteElementById } from '../../../src/database/middleware';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { checkStixCoreRelationshipMapping, isRelationBuiltin } from '../../../src/database/stix';
import type { StoreRelation } from '../../../src/types/store';
import { READ_INDEX_DRAFT_OBJECTS } from '../../../src/database/utils';

vi.mock('../../../src/config/conf', async (importOriginal) => ({
  ...await importOriginal<any>(),
  logMigration: { info: vi.fn() },
}));
vi.mock('../../../src/utils/access', async (importOriginal) => ({
  ...await importOriginal<any>(),
  SYSTEM_USER: {},
  executionContext: vi.fn((source: string, _user?: unknown, draftContext?: string) => ({ source, draft_context: draftContext })),
}));
vi.mock('../../../src/database/engine', async (importOriginal) => ({ ...await importOriginal<any>(), elDeleteByQueryForMigration: vi.fn() }));
vi.mock('../../../src/database/middleware-loader', () => ({ fullRelationsList: vi.fn() }));
vi.mock('../../../src/database/middleware', () => ({ deleteElementById: vi.fn() }));

const draftRelation = (id: string, draftId: string, operation: string) => ({
  internal_id: id, draft_ids: [draftId], draft_change: { draft_operation: operation },
});
const givenRelations = (live: object[], inDrafts: object[]) => {
  vi.mocked(fullRelationsList).mockImplementation(async (_context, _user, _type, args: any) => (args.indices ? inDrafts : live) as any);
};
const deletions = () => vi.mocked(deleteElementById).mock.calls.map(([context, , id, type, opts]) => [context.draft_context, id, type, opts]);

describe('Migration: delete "Intrusion Set attributed to Campaign" relationships', () => {
  beforeEach(() => vi.clearAllMocks());

  it('should permanently delete each live relationship in this direction only', async () => {
    givenRelations([{ internal_id: 'rel-1' }, { internal_id: 'rel-2' }], []);
    const next = vi.fn();

    await up(next);

    expect(vi.mocked(fullRelationsList).mock.calls.map(([, , type, args]) => [type, args])).toContainEqual(
      ['attributed-to', { fromTypes: ['Intrusion-Set'], toTypes: ['Campaign'] }],
    );
    expect(deletions()).toEqual([
      [undefined, 'rel-1', 'attributed-to', { forceDelete: true }],
      [undefined, 'rel-2', 'attributed-to', { forceDelete: true }],
    ]);
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('should be able to publish the deletion, without allowing the relationship anymore afterwards', async () => {
    givenRelations([{ internal_id: 'rel-1' }], []);
    const relation = { entity_type: 'attributed-to', fromType: 'Intrusion-Set', toType: 'Campaign' } as StoreRelation;
    // Publishing the deletion event converts the relationship to STIX
    vi.mocked(deleteElementById).mockImplementationOnce(async () => isRelationBuiltin(relation) as any);

    await up(vi.fn());

    expect(deleteElementById).toHaveBeenCalledTimes(1);
    expect(checkStixCoreRelationshipMapping('Intrusion-Set', 'Campaign', 'attributed-to')).toBe(false);
  });

  it('should delete the relationships of drafts in their draft, before the live ones', async () => {
    givenRelations([{ internal_id: 'rel-live' }], [
      draftRelation('rel-created', 'draft-1', 'create'),
      draftRelation('rel-live', 'draft-2', 'update'),
      draftRelation('rel-linked', 'draft-2', 'update_linked'),
    ]);

    await up(vi.fn());

    expect(vi.mocked(fullRelationsList).mock.calls[0][3]).toEqual({
      fromTypes: ['Intrusion-Set'], toTypes: ['Campaign'], indices: [READ_INDEX_DRAFT_OBJECTS], includeDeletedInDraft: true,
    });
    expect(deletions()).toEqual([
      ['draft-1', 'rel-created', 'attributed-to', undefined],
      ['draft-2', 'rel-live', 'attributed-to', undefined],
      ['draft-2', 'rel-linked', 'attributed-to', undefined],
      [undefined, 'rel-live', 'attributed-to', { forceDelete: true }],
    ]);
  });

  it('should not delete again a relationship already deleted in its draft', async () => {
    givenRelations([], [draftRelation('rel-1', 'draft-1', 'delete'), draftRelation('rel-2', 'draft-1', 'delete_linked')]);

    await up(vi.fn());

    expect(deleteElementById).not.toHaveBeenCalled();
  });

  it('should remove what is left of these relationships in the draft index', async () => {
    givenRelations([], []);
    const next = vi.fn();

    await up(next);

    const [, indices, body] = vi.mocked(elDeleteByQueryForMigration).mock.calls[0] as any[];
    expect(indices).toEqual([READ_INDEX_DRAFT_OBJECTS]);
    const serialized = JSON.stringify(body);
    expect(serialized).toContain('attributed-to');
    expect(serialized).toContain('attributed-to_from');
    expect(serialized).toContain('Intrusion-Set');
    expect(serialized).toContain('attributed-to_to');
    expect(serialized).toContain('Campaign');
    expect(next).toHaveBeenCalledTimes(1);
  });
});
