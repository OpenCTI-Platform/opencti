import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createEntity, deleteElementById } from '../../../../src/database/middleware';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { publishUserAction } from '../../../../src/listener/UserActionListener';
import { addDraftWorkspace, deleteDraftWorkspace } from '../../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../../src/modules/draftWorkspace/draftWorkspace-types';
import { KNOWLEDGE_KNUPDATE_KNDELETE } from '../../../../src/utils/access';

vi.mock('../../../../src/database/engine', () => ({
  elAggregationCount: vi.fn(),
  elCount: vi.fn(),
  elFindByIds: vi.fn(),
  elList: vi.fn(),
  elLoadById: vi.fn(),
  loadDraftElement: vi.fn(),
}));

vi.mock('../../../../src/database/draft-engine', () => ({
  elDeleteDraftContextFromUsers: vi.fn(),
  elDeleteDraftContextFromWorks: vi.fn(),
  elDeleteDraftElements: vi.fn(),
  resolveDraftUpdateFiles: vi.fn(),
}));

vi.mock('../../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  deleteElementById: vi.fn(),
}));

vi.mock('../../../../src/database/middleware-loader', () => ({
  fullEntitiesList: vi.fn(async () => []),
  storeLoadById: vi.fn(),
}));

vi.mock('../../../../src/database/file-storage', () => ({
  deleteAllDraftFiles: vi.fn(),
}));

vi.mock('../../../../src/database/redis', () => ({
  notify: vi.fn().mockImplementation((_, element) => Promise.resolve(element)),
  setEditContext: vi.fn(),
}));

vi.mock('../../../../src/manager/telemetryManager', () => ({
  addDraftCreationCount: vi.fn(),
  addDraftValidationCount: vi.fn(),
}));

vi.mock('../../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

const mockContext = { source: 'testing' } as any;
const mockUser = { id: 'user-id', capabilities: [{ name: KNOWLEDGE_KNUPDATE_KNDELETE }] } as any;

describe('draftWorkspace-domain user actions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('publishes the draft deletion as an administration event', async () => {
    const draft = { id: 'draft-id', name: 'draft-name', draft_status: 'open', entity_type: ENTITY_TYPE_DRAFT_WORKSPACE };
    vi.mocked(storeLoadById).mockResolvedValue(draft as any);
    vi.mocked(deleteElementById).mockResolvedValue(draft as any);

    await deleteDraftWorkspace(mockContext, mockUser, 'draft-id');

    expect(publishUserAction).toHaveBeenCalledWith({
      user: mockUser,
      event_type: 'mutation',
      event_scope: 'delete',
      event_access: 'administration',
      message: 'deletes draft workspace `draft-name`',
      context_data: {
        id: 'draft-id',
        entity_type: ENTITY_TYPE_DRAFT_WORKSPACE,
        input: draft,
      },
    });
  });

  it('publishes the draft creation as an administration event', async () => {
    vi.mocked(createEntity).mockResolvedValue({ id: 'draft-id', name: 'draft-name' } as any);
    const input = { name: 'draft-name' } as any;

    await addDraftWorkspace(mockContext, mockUser, input);

    expect(publishUserAction).toHaveBeenCalledWith({
      user: mockUser,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: 'creates draft workspace `draft-name`',
      context_data: {
        id: 'draft-id',
        entity_type: ENTITY_TYPE_DRAFT_WORKSPACE,
        input,
      },
    });
  });
});
