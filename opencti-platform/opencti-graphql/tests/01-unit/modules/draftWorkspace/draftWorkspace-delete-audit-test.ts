import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  createRelation: vi.fn(),
  deleteElementById: vi.fn(),
  deleteRelationsByFromAndTo: vi.fn(),
  distributionEntities: vi.fn(),
  stixLoadByIds: vi.fn(),
  timeSeriesEntities: vi.fn(),
  updateAttribute: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', () => ({
  storeLoadById: vi.fn(),
  fullEntitiesList: vi.fn(async () => []),
  fullRelationsList: vi.fn(async () => []),
  pageEntitiesConnection: vi.fn(),
  pageRelationsConnection: vi.fn(),
}));
vi.mock('../../../../src/database/draft-engine', () => ({
  elDeleteDraftContextFromUsers: vi.fn(),
  elDeleteDraftContextFromWorks: vi.fn(),
  elDeleteDraftElements: vi.fn(),
  resolveDraftUpdateFiles: vi.fn(),
}));
vi.mock('../../../../src/database/file-storage', () => ({ deleteAllDraftFiles: vi.fn() }));
vi.mock('../../../../src/database/redis', () => ({ notify: vi.fn(async () => undefined), setEditContext: vi.fn() }));
vi.mock('../../../../src/listener/UserActionListener', () => ({ publishUserAction: vi.fn() }));
vi.mock('../../../../src/manager/telemetryManager', () => ({ addDraftCreationCount: vi.fn(), addDraftValidationCount: vi.fn() }));

import { addDraftWorkspace, deleteDraftWorkspace } from '../../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { publishUserAction } from '../../../../src/listener/UserActionListener';
import { createEntity, deleteElementById } from '../../../../src/database/middleware';
import { storeLoadById, fullEntitiesList } from '../../../../src/database/middleware-loader';
import { KNOWLEDGE_KNUPDATE_KNDELETE, MEMBER_ACCESS_RIGHT_EDIT } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const draft = { id: 'draft-id', name: 'My draft', entity_type: 'DraftWorkspace' };
const user = {
  id: 'user-id',
  capabilities: [{ name: KNOWLEDGE_KNUPDATE_KNDELETE }],
  // Member of the draft with edit right, so the delete is allowed
  allowed_marking: [],
  origin: { socket: 'query', user_id: 'user-id' },
} as unknown as AuthUser;
const context = { user } as unknown as AuthContext;

describe('Draft workspace deletion audit', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(storeLoadById).mockResolvedValue({ ...draft, authorized_members: [{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_EDIT }] } as never);
    vi.mocked(deleteElementById).mockResolvedValue(draft as never);
    vi.mocked(fullEntitiesList).mockResolvedValue([]);
    vi.mocked(createEntity).mockResolvedValue(draft as never);
  });

  it('audits the draft deletion at administration access, so it is logged for every user', async () => {
    await deleteDraftWorkspace(context, user, draft.id);
    expect(publishUserAction).toHaveBeenCalledTimes(1);
    expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
      event_scope: 'delete',
      event_access: 'administration',
      message: 'deletes draft workspace `My draft`',
    }));
  });

  it('keeps the per-draft deletion at extended access for internal callers, since the retention run has its own administration summary', async () => {
    const internalUser = { ...user, origin: { socket: 'internal', user_id: user.id } } as unknown as AuthUser;
    await deleteDraftWorkspace({ user: internalUser } as unknown as AuthContext, internalUser, draft.id);
    expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
      event_scope: 'delete',
      event_access: 'extended',
    }));
  });

  it('audits the draft creation at administration access, so it is logged for every user', async () => {
    await addDraftWorkspace(context, user, { name: draft.name } as never);
    expect(publishUserAction).toHaveBeenCalledTimes(1);
    expect(publishUserAction).toHaveBeenCalledWith(expect.objectContaining({
      event_scope: 'create',
      event_access: 'administration',
      message: 'creates draft workspace `My draft`',
    }));
  });
});
