import { describe, expect, it, vi, beforeEach } from 'vitest';
import * as jsonpatch from 'fast-json-patch';

// Mock all external dependencies before importing the modules under test
vi.mock('../../../../src/http/httpAuthenticatedContext', () => ({
  createAuthenticatedContext: vi.fn(),
}));
vi.mock('../../../../src/database/cache', () => ({
  getEntitiesListFromCache: vi.fn(),
  getEntityFromCache: vi.fn(),
}));
vi.mock('../../../../src/modules/dataSharing/dataSharing-utils', () => ({
  resolvePublicUser: vi.fn(),
  validatePublicUserId: vi.fn(),
}));
vi.mock('../../../../src/modules/dataSharing/taxiiCollection-domain', () => ({
  findById: vi.fn(),
}));
vi.mock('../../../../src/modules/dataSharing/feed-domain', () => ({
  findById: vi.fn(),
}));
vi.mock('../../../../src/http/httpServer-draft', () => ({
  checkDraftInContext: vi.fn(),
}));
vi.mock('../../../../src/utils/access', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/utils/access')>();
  return {
    ...actual,
    executionContext: vi.fn(() => ({ user: null, user_inside_platform_organization: false })),
    isUserHasCapability: vi.fn(() => true),
    isUserInPlatformOrganization: vi.fn(() => false),
  };
});
vi.mock('../../../../src/config/conf', async () => {
  const actual = await vi.importActual('../../../../src/config/conf');
  return {
    ...actual,
    logApp: { info: vi.fn(), error: vi.fn(), debug: vi.fn(), warn: vi.fn() },
  };
});
// Prevent module-level DB connections
vi.mock('../../../../src/database/redis');
vi.mock('../../../../src/database/stream/stream-handler', () => ({ createStreamProcessor: vi.fn() }));
vi.mock('../../../../src/database/engine', () => ({ elCount: vi.fn(), elList: vi.fn(), elFindByIds: vi.fn() }));
vi.mock('../../../../src/database/middleware-loader', () => ({ fullRelationsList: vi.fn(), fullEntitiesList: vi.fn() }));
vi.mock('../../../../src/database/middleware', () => ({ stixLoadById: vi.fn(), storeLoadByIdsWithRefs: vi.fn(), fullEntitiesOrRelationsList: vi.fn() }));
vi.mock('../../../../src/schema/identifier', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/schema/identifier')>();
  return { ...actual, generateInternalId: vi.fn(() => 'mock-id') };
});

import { createAuthenticatedContext } from '../../../../src/http/httpAuthenticatedContext';
import { getEntitiesListFromCache, getEntityFromCache } from '../../../../src/database/cache';
import { resolvePublicUser } from '../../../../src/modules/dataSharing/dataSharing-utils';
import { findById as findTaxiiCollection } from '../../../../src/modules/dataSharing/taxiiCollection-domain';
// eslint-disable-next-line import/extensions
import { authenticate, authenticateForPublic, sendEventWithFilteredObjectRefs } from '../../../../src/graphql/sseMiddleware.js';
import { elFindByIds } from '../../../../src/database/engine';
// eslint-disable-next-line import/extensions
import { extractUserAndCollection, checkAuthenticationFromRequest } from '../../../../src/http/httpTaxii.js';
import { resolveUserForFeed } from '../../../../src/http/httpRollingFeed.js';
import initHttpRollingFeeds from '../../../../src/http/httpRollingFeed.js';
import { findById as findFeedById } from '../../../../src/modules/dataSharing/feed-domain';
import { checkDraftInContext } from '../../../../src/http/httpServer-draft';
import { emptyFilterGroup } from '../../../../src/utils/filtering/filtering-utils';
import { computeJsonPatch } from '../../../../src/utils/json-patch';
import { ForbiddenAccess, FunctionalError } from '../../../../src/config/errors';
import { logApp } from '../../../../src/config/conf';

// ─── helpers ─────────────────────────────────────────────────────────────────

const makeMockReq = (params: Record<string, string> = {}, headers: Record<string, string> = {}) => ({
  params,
  headers,
  query: {},
  context: undefined as any,
  expirationTime: undefined as any,
  user: undefined as any,
  userId: undefined as any,
  capabilities: undefined as any,
  allowed_marking: undefined as any,
  collection: undefined as any,
  streamFilters: undefined as any,
  on: vi.fn(),
});

const makeMockRes = () => {
  const res: any = {
    statusMessage: '',
    status: vi.fn().mockReturnThis(),
    end: vi.fn().mockReturnThis(),
    send: vi.fn().mockReturnThis(),
    json: vi.fn().mockReturnThis(),
  };
  return res;
};

const MOCK_STREAM_COLLECTION = {
  id: 'stream-1',
  stream_public: true,
  stream_public_user_id: 'public-user-id',
  stream_live: true,
  filters: JSON.stringify(emptyFilterGroup),
  restricted_members: [],
};

const MOCK_TAXII_COLLECTION = {
  id: 'taxii-1',
  taxii_public: true,
  taxii_public_user_id: 'public-user-id',
};

const MOCK_PUBLIC_USER = {
  id: 'public-user-id',
  user_email: 'public@test.com',
  capabilities: [],
  allowed_marking: [],
};

// ─── authenticateForPublic (sseMiddleware) ───────────────────────────────────

describe('authenticateForPublic middleware', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('calls next() and sets req.user for a public stream with no auth user', async () => {
    const mockContext: any = { user: null, user_inside_platform_organization: false };
    vi.mocked(createAuthenticatedContext).mockResolvedValue(mockContext);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([MOCK_STREAM_COLLECTION] as any);
    vi.mocked(resolvePublicUser).mockResolvedValue(MOCK_PUBLIC_USER as any);
    vi.mocked(getEntityFromCache).mockResolvedValue({ platform_organization: null } as any);

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.user).toBe(MOCK_PUBLIC_USER);
    expect(req.userId).toBe('public-user-id');
    expect(resolvePublicUser).toHaveBeenCalledWith(mockContext, MOCK_STREAM_COLLECTION);
    expect(res.status).not.toHaveBeenCalled();
  });

  it('recomputes user_inside_platform_organization for the resolved public user even when an admin is authenticated', async () => {
    // Simulates an admin (bypass, inside platform org) accessing a public stream URL.
    // user_inside_platform_organization must be overridden to reflect the *public user*, not the admin.
    const adminUser = { id: 'admin-id', user_email: 'admin@test.com', capabilities: [], allowed_marking: [], organizations: [] };
    const mockContext: any = { user: adminUser, user_inside_platform_organization: true };
    vi.mocked(createAuthenticatedContext).mockResolvedValue(mockContext);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([MOCK_STREAM_COLLECTION] as any);
    vi.mocked(resolvePublicUser).mockResolvedValue({ ...MOCK_PUBLIC_USER, organizations: [{ internal_id: 'filigran-org' }] } as any);
    vi.mocked(getEntityFromCache).mockResolvedValue({ platform_organization: 'bae-org-id' } as any);
    // isUserInPlatformOrganization returns false: public user (Filigran) is NOT in the platform org (BAE)
    const { isUserInPlatformOrganization } = await import('../../../../src/utils/access');
    vi.mocked(isUserInPlatformOrganization).mockReturnValue(false);

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.user).not.toBe(adminUser);
    // Context must now reflect the public user's org membership, NOT the admin's
    expect(mockContext.user_inside_platform_organization).toBe(false);
  });

  it('returns 401 when stream does not exist and user is unauthenticated', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([] as any);

    const req = makeMockReq({ id: 'nonexistent-stream' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
  });

  it('returns 401 when stream is not public and user is unauthenticated', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([
      { ...MOCK_STREAM_COLLECTION, stream_public: false },
    ] as any);

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
  });

  it('returns 500 when resolvePublicUser throws', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([MOCK_STREAM_COLLECTION] as any);
    vi.mocked(resolvePublicUser).mockRejectedValue(new Error('Public user not found'));

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.statusMessage).toBe('Public stream configuration error');
  });

  it('answers 403 with the refusal message and no error log when the public stream is refused', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([MOCK_STREAM_COLLECTION] as any);
    vi.mocked(resolvePublicUser).mockRejectedValue(ForbiddenAccess('The public live stream stream-1 has no public user'));

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.statusMessage).toBe('The public live stream stream-1 has no public user');
    expect(logApp.error).not.toHaveBeenCalled();
    // Already logged once per stream by resolvePublicUser
    expect(logApp.warn).not.toHaveBeenCalled();
  });

  it('answers with the error status and logs a warning when the public user of the stream is misconfigured', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([MOCK_STREAM_COLLECTION] as any);
    vi.mocked(resolvePublicUser).mockRejectedValue(FunctionalError('The user configured for this public sharing no longer exists', { userId: 'user-1' }));

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.statusMessage).toBe('The user configured for this public sharing no longer exists');
    expect(logApp.warn).toHaveBeenCalledWith('Public stream refused', expect.objectContaining({ cause: expect.anything() }));
  });

  it('calls next() with authenticated user on a private stream', async () => {
    const mockAuthUser = { id: 'auth-user', user_email: 'auth@test.com', capabilities: [], allowed_marking: [] };
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: mockAuthUser } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([
      { ...MOCK_STREAM_COLLECTION, stream_public: false, restricted_members: [] },
    ] as any);
    // isUserHasCapability returns true by default from mock

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(req.user).toBe(mockAuthUser);
  });
});

// ─── sendEventWithFilteredObjectRefs (object_refs redaction) ─────────────────

describe('sendEventWithFilteredObjectRefs', () => {
  const CACHED_REF = 'malware--cached';
  const ACCESSIBLE_UNCACHED_REF = 'malware--accessible';
  const RESTRICTED_UNCACHED_REF = 'malware--restricted';

  const makeEvent = (objectRefs?: string[]) => ({
    eventId: 'event-1',
    eventType: 'update',
    eventData: { data: { id: 'report--x', ...(objectRefs ? { object_refs: objectRefs } : {}) } },
  });

  beforeEach(() => {
    vi.clearAllMocks();
  });

  // Refs accessible to the user but missing from the cache (e.g. evicted) must be recovered
  // through the access-controlled elFindByIds and kept in object_refs.
  it('keeps accessible refs that are not in cache by resolving them through elFindByIds', async () => {
    const cache = new Map([[CACHED_REF, 'hit']]);
    const client = { sendEvent: vi.fn() };
    // The access-controlled lookup returns only the accessible ref, not the restricted one
    vi.mocked(elFindByIds).mockResolvedValue({ [ACCESSIBLE_UNCACHED_REF]: { standard_id: ACCESSIBLE_UNCACHED_REF } } as any);

    const event = makeEvent([CACHED_REF, ACCESSIBLE_UNCACHED_REF, RESTRICTED_UNCACHED_REF]);
    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    // Only the uncached refs are looked up, with the all-ids map option
    expect(elFindByIds).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      [ACCESSIBLE_UNCACHED_REF, RESTRICTED_UNCACHED_REF],
      expect.objectContaining({ toMap: true, mapWithAllIds: true }),
    );
    // Cached + accessible-uncached kept, restricted dropped
    expect(event.eventData.data.object_refs).toEqual([CACHED_REF, ACCESSIBLE_UNCACHED_REF]);
    expect(client.sendEvent).toHaveBeenCalledWith('event-1', 'update', event.eventData);
  });

  it('does not query elFindByIds when every ref is already in cache', async () => {
    const cache = new Map([[CACHED_REF, 'hit'], [ACCESSIBLE_UNCACHED_REF, 'hit']]);
    const client = { sendEvent: vi.fn() };

    const event = makeEvent([CACHED_REF, ACCESSIBLE_UNCACHED_REF]);
    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    expect(elFindByIds).not.toHaveBeenCalled();
    expect(event.eventData.data.object_refs).toEqual([CACHED_REF, ACCESSIBLE_UNCACHED_REF]);
    expect(client.sendEvent).toHaveBeenCalledWith('event-1', 'update', event.eventData);
  });

  it('sends the event untouched when there is no object_refs', async () => {
    const cache = new Map();
    const client = { sendEvent: vi.fn() };

    const event = makeEvent();
    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    expect(elFindByIds).not.toHaveBeenCalled();
    expect(client.sendEvent).toHaveBeenCalledWith('event-1', 'update', event.eventData);
  });

  const makeUpdateEvent = (previousRefs: string[], currentRefs: string[]) => {
    const previous = { id: 'report--x', object_refs: previousRefs };
    const current = { id: 'report--x', object_refs: currentRefs };
    return {
      eventId: 'event-1',
      eventType: 'update',
      eventData: { data: current, context: { patch: computeJsonPatch(previous, current), reverse_patch: computeJsonPatch(current, previous) } },
    };
  };

  it('removes restricted refs from the update patches when kept refs are replaced as a whole', async () => {
    const accessibleRefs = Array.from({ length: 1500 }, (_, index) => `malware--accessible-${index}`);
    const cache = new Map(accessibleRefs.map((ref) => [ref, 'hit']));
    const client = { sendEvent: vi.fn() };
    vi.mocked(elFindByIds).mockResolvedValue({} as any);
    const event = makeUpdateEvent([RESTRICTED_UNCACHED_REF, ...accessibleRefs], [RESTRICTED_UNCACHED_REF, ...accessibleRefs.slice(1001)]);
    expect(JSON.stringify(event.eventData.context)).toContain(RESTRICTED_UNCACHED_REF);

    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    const [, , sentEventData] = vi.mocked(client.sendEvent).mock.calls[0];
    expect(JSON.stringify(sentEventData)).not.toContain(RESTRICTED_UNCACHED_REF);
    expect(sentEventData.data.object_refs).toEqual(accessibleRefs.slice(1001));
    expect(jsonpatch.applyPatch(structuredClone(sentEventData.data), sentEventData.context.reverse_patch).newDocument.object_refs).toEqual(accessibleRefs);
  });

  it('removes a restricted ref added by the update from the update patches', async () => {
    const cache = new Map([[CACHED_REF, 'hit']]);
    const client = { sendEvent: vi.fn() };
    vi.mocked(elFindByIds).mockResolvedValue({} as any);
    const event = makeUpdateEvent([CACHED_REF], [CACHED_REF, RESTRICTED_UNCACHED_REF]);

    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    const [, , sentEventData] = vi.mocked(client.sendEvent).mock.calls[0];
    expect(JSON.stringify(sentEventData)).not.toContain(RESTRICTED_UNCACHED_REF);
    expect(sentEventData.context).toEqual({ patch: [], reverse_patch: [] });
  });

  it('keeps the update patches when every ref is accessible', async () => {
    const cache = new Map([[CACHED_REF, 'hit'], [ACCESSIBLE_UNCACHED_REF, 'hit']]);
    const client = { sendEvent: vi.fn() };
    const event = makeUpdateEvent([CACHED_REF], [CACHED_REF, ACCESSIBLE_UNCACHED_REF]);
    const { context } = event.eventData;

    await sendEventWithFilteredObjectRefs({} as any, {} as any, cache as any, client as any, event as any);

    expect(elFindByIds).not.toHaveBeenCalled();
    expect(event.eventData.context).toBe(context);
  });
});

// ─── authenticate (sseMiddleware, private stream token auth) ─────────────────

describe('authenticate middleware (OTP enforcement)', () => {
  const AUTH_USER = { id: 'auth-user', user_email: 'auth@test.com', capabilities: [{ name: 'KNOWLEDGE' }], allowed_marking: [] };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns 401 when otp_mandatory is true and user_otp_validated is false (OTP already activated)', async () => {
    // Regression: a stream must not be accessible when the platform enforces OTP
    // and the session has not validated it -> checkOTPValidationStatus => VALIDATION_REQUIRED
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { ...AUTH_USER, otp_activated: true },
      otp_mandatory: true,
      user_otp_validated: false,
    } as any);

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.statusMessage).toContain('validate your two-factor authentication');
    expect(req.user).toBeUndefined();
  });

  it('returns 401 when otp_mandatory is true, user_otp_validated is false and OTP is not yet activated', async () => {
    // checkOTPValidationStatus => ACTIVATION_REQUIRED
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { ...AUTH_USER, otp_activated: false },
      otp_mandatory: true,
      user_otp_validated: false,
    } as any);

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.statusMessage).toContain('activate your two-factor authentication');
  });

  it('calls next() and populates req when OTP is validated', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { ...AUTH_USER, otp_activated: true },
      otp_mandatory: true,
      user_otp_validated: true,
    } as any);

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(res.status).not.toHaveBeenCalled();
    expect(req.user).toEqual({ ...AUTH_USER, otp_activated: true });
    expect(req.userId).toBe('auth-user');
    expect(req.capabilities).toEqual(AUTH_USER.capabilities);
  });

  it('calls next() when otp_mandatory is false and user has not self-activated OTP', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { ...AUTH_USER, otp_activated: false },
      otp_mandatory: false,
      user_otp_validated: false,
    } as any);

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).toHaveBeenCalled();
    expect(res.status).not.toHaveBeenCalled();
  });

  it('returns 401 when no user is resolved from the context', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: null } as any);

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.statusMessage).toContain('not authenticated');
  });

  it('returns 500 when context resolution throws', async () => {
    vi.mocked(createAuthenticatedContext).mockRejectedValue(new Error('boom'));

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.statusMessage).toBe('Error in stream');
  });
});

// ─── extractUserAndCollection (httpTaxii) ────────────────────────────────────

describe('extractUserAndCollection middleware helper (TAXII)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns context, public user and collection for a public taxii collection', async () => {
    vi.mocked(findTaxiiCollection).mockResolvedValue(MOCK_TAXII_COLLECTION as any);
    vi.mocked(resolvePublicUser).mockResolvedValue(MOCK_PUBLIC_USER as any);
    vi.mocked(getEntityFromCache).mockResolvedValue({ platform_organization: null } as any);

    const req = makeMockReq();
    const res = makeMockRes();

    const result = await extractUserAndCollection(req, res, 'taxii-1');

    expect(result.context).toBeDefined();
    expect(result.user).toBe(MOCK_PUBLIC_USER);
    expect(result.collection).toBe(MOCK_TAXII_COLLECTION);
    expect(resolvePublicUser).toHaveBeenCalledWith(result.context, MOCK_TAXII_COLLECTION);
  });

  it('throws ForbiddenAccess when collection not found', async () => {
    vi.mocked(findTaxiiCollection).mockResolvedValue(null as any);

    const req = makeMockReq();
    const res = makeMockRes();

    await expect(extractUserAndCollection(req, res, 'nonexistent')).rejects.toThrow();
  });
});

// ─── resolveUserForFeed (httpRollingFeed) ────────────────────────────────────

describe('resolveUserForFeed helper', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns authenticated user when context.user is set and feed is private', async () => {
    const mockUser = { id: 'auth-user', user_email: 'auth@test.com' } as any;
    const context = { user: mockUser } as any;
    const feed = { feed_public: false, feed_public_user_id: undefined } as any;

    const result = await resolveUserForFeed(context, feed);

    expect(result).toBe(mockUser);
    expect(resolvePublicUser).not.toHaveBeenCalled();
  });

  it('calls resolvePublicUser for a public feed even when an authenticated user is in context (admin session)', async () => {
    // Admin is authenticated but the feed is public — the public user must always win.
    const adminUser = { id: 'admin-id', user_email: 'admin@test.com' } as any;
    vi.mocked(resolvePublicUser).mockResolvedValue({ id: 'public-user' } as any);
    const context = { user: adminUser } as any;
    const feed = { feed_public: true, feed_public_user_id: 'public-id' } as any;

    const result = await resolveUserForFeed(context, feed);

    expect(resolvePublicUser).toHaveBeenCalledWith(context, feed);
    expect(result).toEqual({ id: 'public-user' });
    expect(result).not.toBe(adminUser);
  });

  it('calls resolvePublicUser when context.user is null (public feed, no session)', async () => {
    vi.mocked(resolvePublicUser).mockResolvedValue({ id: 'public-user' } as any);
    const context = { user: null } as any;
    const feed = { feed_public: true, feed_public_user_id: 'public-id' } as any;

    const result = await resolveUserForFeed(context, feed);

    expect(resolvePublicUser).toHaveBeenCalledWith(context, feed);
    expect(result).toEqual({ id: 'public-user' });
  });
});

// ─── draft-context authorization regression (security fix, non-GraphQL routes) ──
// These routes read `context.draft_context` (set from the `opencti-draft-id`
// header) to overlay draft-scoped data, but historically only the GraphQL
// context enforced draft membership via `checkDraftInContext`. Each route
// below must call it and must abort — without touching feed/collection/stream
// data — the moment it rejects.

describe('checkAuthenticationFromRequest (TAXII) draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('rejects when the caller is not authorized for the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-b', capabilities: [] },
      draft_context: 'restricted-draft',
    } as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(new Error('Draft restricted-draft cannot be found'));

    const req = makeMockReq();
    const res = makeMockRes();

    await expect(checkAuthenticationFromRequest(req, res)).rejects.toThrow('Draft restricted-draft cannot be found');
    expect(checkDraftInContext).toHaveBeenCalled();
  });

  it('returns the context when the draft check passes', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-a', capabilities: [] },
      draft_context: 'own-draft',
    } as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined);

    const req = makeMockReq();
    const res = makeMockRes();

    const context = await checkAuthenticationFromRequest(req, res);

    expect(context.user?.id).toBe('user-a');
  });
});

describe('extractUserAndCollection (TAXII) draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('does not return a private collection when the caller cannot access the requested draft', async () => {
    vi.mocked(findTaxiiCollection).mockResolvedValue({ ...MOCK_TAXII_COLLECTION, taxii_public: false } as any);
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-b', capabilities: [] },
      draft_context: 'restricted-draft',
    } as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(new Error('Draft restricted-draft cannot be found'));

    const req = makeMockReq();
    const res = makeMockRes();

    await expect(extractUserAndCollection(req, res, 'taxii-1')).rejects.toThrow('Draft restricted-draft cannot be found');
  });
});

describe('rolling feed route (httpRollingFeed) draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const captureFeedHandler = () => {
    let handler: any;
    const fakeApp = { get: (_path: string, h: any) => {
      handler = h;
    } };
    initHttpRollingFeeds(fakeApp as any);
    return handler;
  };

  it('does not stream feed content when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-b', capabilities: [] },
      draft_context: 'restricted-draft',
    } as any);
    vi.mocked(findFeedById).mockResolvedValue({
      feed_public: true,
      feed_types: [],
      feed_attributes: [],
      separator: ',',
      include_header: false,
      rolling_time: 5,
    } as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(new Error('Draft restricted-draft cannot be found'));

    const handler = captureFeedHandler();
    const req = { params: { id: 'feed-1' }, headers: {} };
    const res = { set: vi.fn(), setHeader: vi.fn(), status: vi.fn().mockReturnThis(), send: vi.fn(), write: vi.fn() };

    await handler(req, res);

    expect(checkDraftInContext).toHaveBeenCalled();
    expect(res.write).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(500);
  });
});

describe('authenticate / authenticateForPublic (SSE) draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('authenticate: does not call next() when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-b', capabilities: [], otp_activated: false },
      draft_context: 'restricted-draft',
      otp_mandatory: false,
    } as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(new Error('Draft restricted-draft cannot be found'));

    const req = makeMockReq();
    const res = makeMockRes();
    const next = vi.fn();

    await authenticate(req, res, next);

    expect(checkDraftInContext).toHaveBeenCalled();
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(500);
  });

  it('authenticateForPublic: does not resolve a stream user when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue({
      user: { id: 'user-b', capabilities: [] },
      draft_context: 'restricted-draft',
    } as any);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([
      { ...MOCK_STREAM_COLLECTION, stream_public: false, restricted_members: [] },
    ] as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(new Error('Draft restricted-draft cannot be found'));

    const req = makeMockReq({ id: 'stream-1' });
    const res = makeMockRes();
    const next = vi.fn();

    await authenticateForPublic(req, res, next);

    expect(checkDraftInContext).toHaveBeenCalled();
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(500);
  });
});
