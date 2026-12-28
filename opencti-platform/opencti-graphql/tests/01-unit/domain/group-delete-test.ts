import { beforeEach, describe, expect, it, vi } from 'vitest';
import { groupDelete } from '../../../src/domain/group';
import { deleteElementById } from '../../../src/database/middleware';
import { fullEntitiesThroughRelationsFromList, internalLoadById } from '../../../src/database/middleware-loader';
import { notify } from '../../../src/database/redis';
import { BUS_TOPICS, logApp } from '../../../src/config/conf';
import { ENTITY_TYPE_USER } from '../../../src/schema/internalObject';
import { SYSTEM_USER } from '../../../src/utils/access';
import { ADMIN_USER, testContext, USER_PARTICIPATE } from '../../utils/testQuery';

vi.mock('../../../src/database/middleware', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  deleteElementById: vi.fn(),
}));
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  fullEntitiesThroughRelationsFromList: vi.fn(),
  internalLoadById: vi.fn(),
}));
vi.mock('../../../src/database/redis', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  notify: vi.fn(),
}));
vi.mock('../../../src/listener/UserActionListener', () => ({ publishUserAction: vi.fn() }));

const MEMBER = { id: 'member-id', entity_type: ENTITY_TYPE_USER };

describe('groupDelete', () => {
  let isGroupDeleted: boolean;
  const userRefreshCalls = () => vi.mocked(notify).mock.calls.filter(([topic]) => topic === BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC);

  beforeEach(() => {
    vi.clearAllMocks();
    isGroupDeleted = false;
    vi.mocked(deleteElementById).mockImplementation(async () => {
      isGroupDeleted = true;
      return { id: 'group-id', name: 'group' } as any;
    });
    vi.mocked(internalLoadById).mockResolvedValue({ internal_id: 'group-id' } as any);
    // The member-of relations are removed together with the group
    vi.mocked(fullEntitiesThroughRelationsFromList).mockImplementation(async () => (isGroupDeleted ? [] : [MEMBER]) as any);
    vi.mocked(notify).mockImplementation(async (_topic, instance) => instance);
  });

  it('refreshes the former members once the group is deleted', async () => {
    let wasDeletedAtRefresh: boolean | undefined;
    vi.mocked(notify).mockImplementation(async (topic, instance) => {
      if (topic === BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC) {
        wasDeletedAtRefresh = isGroupDeleted;
      }
      return instance;
    });

    await groupDelete(testContext, ADMIN_USER, 'group-id');

    expect(userRefreshCalls()).toEqual([[BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, [MEMBER], ADMIN_USER]]);
    expect(wasDeletedAtRefresh).toBe(true);
  });

  it('loads the members with the system user, whatever the caller can see', async () => {
    await groupDelete(testContext, USER_PARTICIPATE, 'group-id');

    expect(vi.mocked(internalLoadById).mock.calls[0][1]).toBe(SYSTEM_USER);
    expect(vi.mocked(fullEntitiesThroughRelationsFromList).mock.calls[0][1]).toBe(SYSTEM_USER);
  });

  it('does not look the group up when given its internal id', async () => {
    const internalId = 'b0f0a0c4-3a6e-4c55-9d0e-2f6f1c1a7b11';

    await groupDelete(testContext, ADMIN_USER, internalId);

    expect(internalLoadById).not.toHaveBeenCalled();
    expect(vi.mocked(fullEntitiesThroughRelationsFromList).mock.calls[0][2]).toBe(internalId);
  });

  it('loads no member when the group does not exist', async () => {
    vi.mocked(internalLoadById).mockResolvedValue(undefined as any);

    await groupDelete(testContext, ADMIN_USER, 'group-id');

    expect(fullEntitiesThroughRelationsFromList).not.toHaveBeenCalled();
  });

  it('still deletes the group and warns when the members cannot be loaded', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    vi.mocked(fullEntitiesThroughRelationsFromList).mockRejectedValue(new Error('engine down'));

    await expect(groupDelete(testContext, ADMIN_USER, 'group-id')).resolves.toEqual('group-id');

    expect(isGroupDeleted).toBe(true);
    expect(warn).toHaveBeenCalledOnce();
  });
});
