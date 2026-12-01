import { describe, it, expect, vi, beforeEach } from 'vitest';
import { FORBIDDEN_ACCESS } from '../../../../src/config/errors';
import * as Cache from '../../../../src/database/cache';
import * as Middleware from '../../../../src/database/middleware';
import * as MiddlewareLoader from '../../../../src/database/middleware-loader';
import * as Engine from '../../../../src/database/engine';
import { createFeed, editFeed } from '../../../../src/modules/dataSharing/feed-domain';
import { createStreamCollection, streamCollectionEditField } from '../../../../src/modules/dataSharing/streamCollection-domain';
import { createTaxiiCollection, taxiiCollectionEditField } from '../../../../src/modules/dataSharing/taxiiCollection-domain';
import type { FeedAddInput, StreamCollectionAddInput, TaxiiCollectionAddInput } from '../../../../src/generated/graphql';
import { SYSTEM_USER, TAXIIAPI_SETCOLLECTIONS } from '../../../../src/utils/access';

// A user with only TAXIIAPI_SETCOLLECTIONS but NOT SETTINGS_SET_ACCESSES
const mockLimitedUser = {
  ...SYSTEM_USER,
  capabilities: [{ name: TAXIIAPI_SETCOLLECTIONS }],
} as any;

vi.mock('../../../../src/database/cache');

vi.mock('../../../../src/database/middleware', () => ({
  createEntity: vi.fn(),
  deleteElementById: vi.fn(),
  updateAttribute: vi.fn().mockResolvedValue({ element: { name: 'test', id: 'mock-id' } }),
  stixLoadByIds: vi.fn(),
}));

vi.mock('../../../../src/database/middleware-loader', () => ({
  pageEntitiesConnection: vi.fn(),
  storeLoadById: vi.fn(),
  fullEntitiesList: vi.fn(),
}));

vi.mock('../../../../src/database/engine', () => ({
  elPaginate: vi.fn(),
  elReplace: vi.fn(),
}));

vi.mock('../../../../src/database/redis', () => ({
  notify: vi.fn(),
  setEditContext: vi.fn(),
  delEditContext: vi.fn(),
}));

vi.mock('../../../../src/database/redis-stream', () => ({
  getStreamProductionRate: vi.fn(),
}));

vi.mock('../../../../src/database/stream/stream-handler', () => ({
  fetchStreamInfo: vi.fn(),
}));

vi.mock('../../../../src/listener/UserActionListener', () => ({
  publishUserAction: vi.fn(),
}));

vi.mock('../../../../src/graphql/streamConsumerRegistry', () => ({
  getConsumersForCollection: vi.fn(),
  getLocalConsumerMetrics: vi.fn(),
}));

vi.mock('../../../../src/config/conf', async () => {
  const actual = await vi.importActual('../../../../src/config/conf');
  return {
    ...actual,
    logApp: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
  };
});

const mockContext = { source: 'testing' } as any;
const mockUser = SYSTEM_USER;

const VALID_USER_ID = 'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb';
const mockRealUser = { id: VALID_USER_ID, name: 'Real User' } as any;
const NONEXISTENT_USER_ID = 'ffffffff-ffff-4fff-ffff-ffffffffffff';

beforeEach(() => {
  vi.clearAllMocks();
});

// ---------- Feed ----------

describe('createFeed domain validation', () => {
  it('should throw when feed_public is true without feed_public_user_id', async () => {
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(createFeed(mockContext, mockUser, input)).rejects.toThrow('A user must be configured when the feed is public');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and feed_public is true', async () => {
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(createFeed(mockContext, mockLimitedUser, input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to create a public feed', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should throw when feed_public_user_id refers to a non-existent user', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_public_user_id: NONEXISTENT_USER_ID, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(createFeed(mockContext, mockUser, input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should call createEntity when feed_public_user_id is valid', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    vi.mocked(Middleware.createEntity).mockResolvedValue({ element: { id: 'new-id', name: 'F' }, isCreation: true } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_public_user_id: VALID_USER_ID, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await createFeed(mockContext, mockUser, input);
    expect(Middleware.createEntity).toHaveBeenCalled();
  });
});

describe('editFeed domain validation', () => {
  it('should throw when feed_public is true without feed_public_user_id', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F' } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(editFeed(mockContext, mockUser, 'feed-id', input)).rejects.toThrow('A user must be configured when the feed is public');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and public fields changed', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: false } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(editFeed(mockContext, mockLimitedUser, 'feed-id', input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to modify public feed settings', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should throw when feed_public_user_id refers to a non-existent user', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F' } as any);
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_public_user_id: NONEXISTENT_USER_ID, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(editFeed(mockContext, mockUser, 'feed-id', input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should throw when clearing feed_public_user_id of a public feed without sending feed_public', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: true, feed_public_user_id: VALID_USER_ID } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public_user_id: null, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(editFeed(mockContext, mockUser, 'feed-id', input)).rejects.toThrow('A user must be configured when the feed is public');
    expect(Engine.elReplace).not.toHaveBeenCalled();
  });

  it('should succeed when clearing feed_public_user_id while making the feed private', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: true, feed_public_user_id: VALID_USER_ID } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: false, feed_public_user_id: null, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await editFeed(mockContext, mockUser, 'feed-id', input);
    expect(Engine.elReplace).toHaveBeenCalled();
  });

  // The stored document is replaced key by key: a null feed_public removes the flag, so the feed is no longer public
  it('should succeed when clearing feed_public_user_id with a null feed_public', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: true, feed_public_user_id: VALID_USER_ID } as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: null, feed_public_user_id: null, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await editFeed(mockContext, mockUser, 'feed-id', input);
    expect(Engine.elReplace).toHaveBeenCalled();
  });

  it('should succeed when editing other fields of a public feed without public user, like the collections', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: true } as any);
    const input = { name: 'Renamed', separator: ',', feed_types: [], feed_attributes: [], feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await editFeed(mockContext, mockUser, 'feed-id', input);
    expect(Engine.elReplace).toHaveBeenCalled();
  });

  it('should succeed when keeping the stored public user of a public feed', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ _index: 'idx', internal_id: 'feed-id', name: 'F', feed_public: true, feed_public_user_id: VALID_USER_ID } as any);
    const input = { name: 'Renamed', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await editFeed(mockContext, mockUser, 'feed-id', input);
    expect(Engine.elReplace).toHaveBeenCalled();
  });

  it('should throw when feed does not exist', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue(undefined as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: false, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await expect(editFeed(mockContext, mockUser, 'missing-id', input)).rejects.toThrow('Feed missing-id cant be found');
  });

  it('should succeed when feed_public_user_id is valid', async () => {
    const mockFeed = { _index: 'idx', internal_id: 'feed-id', name: 'F' } as any;
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue(mockFeed);
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    const input = { name: 'F', separator: ',', feed_types: [], feed_attributes: [], feed_public: true, feed_public_user_id: VALID_USER_ID, feed_date_attribute: 'created_at', rolling_time: 60, include_header: false } as FeedAddInput;
    await editFeed(mockContext, mockUser, 'feed-id', input);
    expect(MiddlewareLoader.storeLoadById).toHaveBeenCalled();
  });
});

// ---------- StreamCollection ----------

describe('createStreamCollection domain validation', () => {
  it('should throw when stream_public is true without stream_public_user_id', async () => {
    const input = { name: 'S', stream_public: true } as StreamCollectionAddInput;
    await expect(createStreamCollection(mockContext, mockUser, input)).rejects.toThrow('A user must be configured when the stream collection is public');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and stream_public is true', async () => {
    const input = { name: 'S', stream_public: true } as StreamCollectionAddInput;
    await expect(createStreamCollection(mockContext, mockLimitedUser, input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to create a public stream collection', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should throw when stream_public_user_id refers to a non-existent user', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = { name: 'S', stream_public: true, stream_public_user_id: NONEXISTENT_USER_ID } as StreamCollectionAddInput;
    await expect(createStreamCollection(mockContext, mockUser, input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should call createEntity when stream_public_user_id is valid', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    vi.mocked(Middleware.createEntity).mockResolvedValue({ element: { id: 'new-stream-id', name: 'S' }, isCreation: true } as any);
    const input = { name: 'S', stream_public: true, stream_public_user_id: VALID_USER_ID } as StreamCollectionAddInput;
    await createStreamCollection(mockContext, mockUser, input);
    expect(Middleware.createEntity).toHaveBeenCalled();
  });

  it('should call createEntity when stream is not public (no user validation needed)', async () => {
    vi.mocked(Middleware.createEntity).mockResolvedValue({ element: { id: 'new-stream-id', name: 'S' }, isCreation: false } as any);
    const input = { name: 'S', stream_public: false } as StreamCollectionAddInput;
    await createStreamCollection(mockContext, mockUser, input);
    expect(Middleware.createEntity).toHaveBeenCalled();
  });
});

describe('streamCollectionEditField validation', () => {
  it('should throw when stream_public_user_id edit refers to a non-existent user', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = [{ key: 'stream_public_user_id', value: [NONEXISTENT_USER_ID] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and public fields are in edit input', async () => {
    const input = [{ key: 'stream_public', value: ['true'] }];
    await expect(streamCollectionEditField(mockContext, mockLimitedUser, 'col-id', input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to modify public stream collection settings', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should proceed when stream_public_user_id edit is valid', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'S', id: 'col-id' } } as any);
    const input = [{ key: 'stream_public_user_id', value: [VALID_USER_ID] }];
    await streamCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should proceed without user validation when stream_public_user_id is not in the edit input', async () => {
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'S', id: 'col-id' } } as any);
    const input = [{ key: 'name', value: ['Updated stream'] }];
    await streamCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
    expect(Cache.getEntitiesMapFromCache).not.toHaveBeenCalled();
  });

  it('should throw when setting stream_public to true but no user ID in input and no user ID on existing collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public_user_id: undefined } as any);
    const input = [{ key: 'stream_public', value: ['true'] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
  });

  it('should proceed when setting stream_public to true and existing collection already has a user ID', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'S', id: 'col-id' } } as any);
    const input = [{ key: 'stream_public', value: ['true'] }];
    await streamCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should throw when clearing stream_public_user_id of a collection that is public', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [''] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when clearing stream_public_user_id while setting stream_public to true', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public: false, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [''] }, { key: 'stream_public', value: ['true'] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when setting stream_public to the boolean true without any public user', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: false } as any);
    const input = [{ key: 'stream_public', value: [true] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when clearing stream_public_user_id while setting stream_public to the boolean true', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: false, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [null] }, { key: 'stream_public', value: [true] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
  });

  it('should throw when removing stream_public_user_id with an empty value of a public collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the stream collection is public');
  });

  // The middleware compares each input with the stored value: a restoring input is dropped as unchanged and the clear is kept
  it('should refuse to clear then restore stream_public_user_id in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [null] }, { key: 'stream_public_user_id', value: [VALID_USER_ID] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('stream_public_user_id can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should refuse to set then clear stream_public_user_id in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public_user_id', value: [VALID_USER_ID] }, { key: 'stream_public_user_id', value: [null] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('stream_public_user_id can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should refuse to set stream_public twice in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'stream_public', value: ['false'] }, { key: 'stream_public_user_id', value: [''] }, { key: 'stream_public', value: ['true'] }];
    await expect(streamCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('stream_public can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should proceed when clearing stream_public_user_id while making the collection private', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public: true, stream_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'S', id: 'col-id' } } as any);
    const input = [{ key: 'stream_public', value: ['false'] }, { key: 'stream_public_user_id', value: [''] }];
    await streamCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should proceed when clearing stream_public_user_id of a private collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'S', stream_public: false, stream_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'S', id: 'col-id' } } as any);
    const input = [{ key: 'stream_public_user_id', value: [''] }];
    await streamCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });
});

// ---------- TaxiiCollection ----------

describe('createTaxiiCollection domain validation', () => {
  it('should throw when taxii_public is true without taxii_public_user_id', async () => {
    const input = { name: 'T', taxii_public: true } as TaxiiCollectionAddInput;
    await expect(createTaxiiCollection(mockContext, mockUser, input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and taxii_public is true', async () => {
    const input = { name: 'T', taxii_public: true } as TaxiiCollectionAddInput;
    await expect(createTaxiiCollection(mockContext, mockLimitedUser, input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to create a public Taxii collection', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should throw when taxii_public_user_id refers to a non-existent user', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = { name: 'T', taxii_public: true, taxii_public_user_id: NONEXISTENT_USER_ID } as TaxiiCollectionAddInput;
    await expect(createTaxiiCollection(mockContext, mockUser, input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should call createEntity when taxii_public_user_id is valid', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    vi.mocked(Middleware.createEntity).mockResolvedValue({ element: { id: 'new-taxii-id', name: 'T' }, isCreation: true } as any);
    const input = { name: 'T', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as TaxiiCollectionAddInput;
    await createTaxiiCollection(mockContext, mockUser, input);
    expect(Middleware.createEntity).toHaveBeenCalled();
  });

  it('should call createEntity when taxii collection is not public (no user validation needed)', async () => {
    vi.mocked(Middleware.createEntity).mockResolvedValue({ element: { id: 'new-taxii-id', name: 'T' }, isCreation: false } as any);
    const input = { name: 'T', taxii_public: false } as TaxiiCollectionAddInput;
    await createTaxiiCollection(mockContext, mockUser, input);
    expect(Middleware.createEntity).toHaveBeenCalled();
  });
});

describe('taxiiCollectionEditField validation', () => {
  it('should throw when taxii_public_user_id edit refers to a non-existent user', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as any);
    const input = [{ key: 'taxii_public_user_id', value: [NONEXISTENT_USER_ID] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('The user configured for this public sharing no longer exists');
  });

  it('should throw when user lacks SETTINGS_SET_ACCESSES and public fields are in edit input', async () => {
    const input = [{ key: 'taxii_public', value: ['true'] }];
    await expect(taxiiCollectionEditField(mockContext, mockLimitedUser, 'col-id', input)).rejects.toMatchObject({ message: 'You must have the SETTINGS_SETACCESSES capability to modify public Taxii collection settings', extensions: { code: FORBIDDEN_ACCESS, data: { http_status: 403 } } });
  });

  it('should proceed when taxii_public_user_id edit is valid', async () => {
    vi.mocked(Cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[VALID_USER_ID, mockRealUser]]) as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'T', id: 'col-id' } } as any);
    const input = [{ key: 'taxii_public_user_id', value: [VALID_USER_ID] }];
    await taxiiCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should proceed without user validation when taxii_public_user_id is not in the edit input', async () => {
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'T', id: 'col-id' } } as any);
    const input = [{ key: 'name', value: ['Updated taxii'] }];
    await taxiiCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
    expect(Cache.getEntitiesMapFromCache).not.toHaveBeenCalled();
  });

  it('should throw when setting taxii_public to true but no user ID in input and no user ID on existing collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public_user_id: undefined } as any);
    const input = [{ key: 'taxii_public', value: ['true'] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
  });

  it('should proceed when setting taxii_public to true and existing collection already has a user ID', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'T', id: 'col-id' } } as any);
    const input = [{ key: 'taxii_public', value: ['true'] }];
    await taxiiCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should throw when clearing taxii_public_user_id of a collection that is public', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [''] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when clearing taxii_public_user_id while setting taxii_public to true', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public: false, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [''] }, { key: 'taxii_public', value: ['true'] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when setting taxii_public to the boolean true without any public user', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: false } as any);
    const input = [{ key: 'taxii_public', value: [true] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should throw when clearing taxii_public_user_id while setting taxii_public to the boolean true', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: false, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [null] }, { key: 'taxii_public', value: [true] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
  });

  it('should throw when removing taxii_public_user_id with an empty value of a public collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('A user must be configured when the Taxii collection is public');
  });

  // The middleware compares each input with the stored value: a restoring input is dropped as unchanged and the clear is kept
  it('should refuse to clear then restore taxii_public_user_id in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [null] }, { key: 'taxii_public_user_id', value: [VALID_USER_ID] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('taxii_public_user_id can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should refuse to set then clear taxii_public_user_id in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public_user_id', value: [VALID_USER_ID] }, { key: 'taxii_public_user_id', value: [null] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('taxii_public_user_id can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should refuse to set taxii_public twice in one edit', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'X', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    const input = [{ key: 'taxii_public', value: ['false'] }, { key: 'taxii_public_user_id', value: [''] }, { key: 'taxii_public', value: ['true'] }];
    await expect(taxiiCollectionEditField(mockContext, mockUser, 'col-id', input)).rejects.toThrow('taxii_public can only be set once per edit');
    expect(Middleware.updateAttribute).not.toHaveBeenCalled();
  });

  it('should proceed when clearing taxii_public_user_id while making the collection private', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public: true, taxii_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'T', id: 'col-id' } } as any);
    const input = [{ key: 'taxii_public', value: ['false'] }, { key: 'taxii_public_user_id', value: [''] }];
    await taxiiCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });

  it('should proceed when clearing taxii_public_user_id of a private collection', async () => {
    vi.mocked(MiddlewareLoader.storeLoadById).mockResolvedValue({ id: 'col-id', name: 'T', taxii_public: false, taxii_public_user_id: VALID_USER_ID } as any);
    vi.mocked(Middleware.updateAttribute).mockResolvedValue({ element: { name: 'T', id: 'col-id' } } as any);
    const input = [{ key: 'taxii_public_user_id', value: [''] }];
    await taxiiCollectionEditField(mockContext, mockUser, 'col-id', input);
    expect(Middleware.updateAttribute).toHaveBeenCalled();
  });
});
