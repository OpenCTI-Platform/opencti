import { once } from 'events';
import * as jsonpatch from 'fast-json-patch';
import { LRUCache } from 'lru-cache';
import { now } from 'moment';
import conf, { basePath, logApp } from '../config/conf';
import { getRequestId, isUserFacingError, safeErrorMessage } from '../http/httpUtils';
import { createStreamProcessor } from '../database/stream/stream-handler';
import { generateInternalId } from '../schema/identifier';
import { stixLoadById, storeLoadByIdsWithRefs } from '../database/middleware';
import { elCount, elList, elFindByIds } from '../database/engine';
import {
  EVENT_TYPE_CREATE,
  EVENT_TYPE_DELETE,
  EVENT_TYPE_DEPENDENCIES,
  EVENT_TYPE_INIT,
  EVENT_TYPE_MERGE,
  EVENT_TYPE_UPDATE,
  extractIdsFromStoreObject,
  isEmptyField,
  isNotEmptyField,
  READ_INDEX_INFERRED_ENTITIES,
  READ_INDEX_INFERRED_RELATIONSHIPS,
  READ_INDEX_STIX_CORE_RELATIONSHIPS,
  READ_INDEX_STIX_META_OBJECTS,
  READ_INDEX_STIX_SIGHTING_RELATIONSHIPS,
  READ_STIX_INDICES,
} from '../database/utils';
import {
  BYPASS,
  checkOTPValidationStatus,
  checkUserCanAccessStixElement,
  computeUserMemberAccessIds,
  isUserCanAccessStixElement,
  isUserCanAccessStreamUpdateEvent,
  isUserHasCapability,
  INTERNAL_USERS,
  isBypassUser,
  isUserAccountActive,
  isUserInPlatformOrganization,
  KNOWLEDGE_ORGANIZATION_RESTRICT,
  OTPValidationStatus,
  SYSTEM_USER,
  TAXIIAPI,
} from '../utils/access';
import { FROM_START_STR, streamEventId, utcDate } from '../utils/format';
import { stixRefsExtractor } from '../schema/stixEmbeddedRelationship';
import { ABSTRACT_STIX_CORE_RELATIONSHIP, ABSTRACT_STIX_OBJECT, buildRefRelationKey, ENTITY_TYPE_CONTAINER, STIX_TYPE_RELATION, STIX_TYPE_SIGHTING } from '../schema/general';
import { FORBIDDEN_ACCESS, isClientAbort, UnsupportedError } from '../config/errors';
import { MARKING_FILTER } from '../utils/filtering/filtering-constants';
import { findFiltersFromKey, isFilterGroupNotEmpty } from '../utils/filtering/filtering-utils';
import { convertFiltersToQueryOptions } from '../utils/filtering/filtering-resolution';
import { getParentTypes } from '../schema/schemaUtils';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import { fullRelationsList } from '../database/middleware-loader';
import { isStixRefRelationship, RELATION_OBJECT } from '../schema/stixRefRelationship';
import { getEntitiesListFromCache, getEntityFromCache } from '../database/cache';
import { ENTITY_TYPE_STREAM_COLLECTION } from '../modules/dataSharing/streamCollection-types';
import { ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import { isStixDomainObjectContainer } from '../schema/stixDomainObject';
import { STIX_SIGHTING_RELATIONSHIP } from '../schema/stixSightingRelationship';
import { generateCreateMessage } from '../database/data-changes';
import { isStixMatchFilterGroup } from '../utils/filtering/filtering-stix/stix-filtering';
import { isOriginMatchFilterGroup } from '../utils/filtering/filtering-stream-origin/stream-origin-filtering';
import { buildFilterEventContext } from '../manager/playbookManager/playbookManagerUtils';
import { STIX_CORE_RELATIONSHIPS } from '../schema/stixCoreRelationship';
import { resolvePublicUser } from '../modules/dataSharing/dataSharing-utils';
import { createAuthenticatedContext } from '../http/httpAuthenticatedContext';
import { checkDraftInContext } from '../http/httpServer-draft';
import { endStreamSessionOverMaxLifetime, resolveUserByIdFromCache } from '../modules/user/user-domain';
import { EVENT_CURRENT_VERSION, sanitizeStreamEventOrigin } from '../database/stream/stream-utils';
import { convertStoreToStix_2_1 } from '../database/stix-2-1-converter';
import { extractStixRepresentative } from '../database/stix-representative';
import { doYield } from '../utils/eventloop-utils';
import { computeJsonPatch } from '../utils/json-patch';
import { registerConsumer, trackEventDelivered, trackEventsProcessed, trackMissingResolution, unregisterConsumer } from './streamConsumerRegistry';
import { getStreamConsumerInformation } from '../modules/dataSharing/streamCollection-domain';

const broadcastClients = {};
const queryIndices = [...READ_STIX_INDICES, READ_INDEX_STIX_META_OBJECTS];
const DEFAULT_LIVE_STREAM = 'live';
const ONE_HOUR = 1000 * 60 * 60;
const MAX_CACHE_TIME = (conf.get('app:live_stream:cache_max_time') ?? 1) * ONE_HOUR;
const MAX_CACHE_SIZE = conf.get('app:live_stream:cache_max_size') ?? 5000;
const HEARTBEAT_PERIOD = conf.get('app:live_stream:heartbeat_period') ?? 5000;
const RESOLUTION_BATCH_SIZE = Math.max(conf.get('app:live_stream:resolution_batch_size') ?? 500, 1);
// Loads stop looking ahead once this many elements are pending. Refs needed to walk on are always loaded.
const RESOLUTION_LOOK_AHEAD_MAX_PENDING = 4 * RESOLUTION_BATCH_SIZE;
// Elements are only loaded to be converted to STIX: members of containers are not needed beyond their ids
const STREAM_LOAD_OPTS = { objectsBaseData: true };

const sendErrorStatus = (_req, res, httpStatus) => {
  try {
    res.status(httpStatus).end();
  } catch (error) {
    // We don't care but can be interesting for debug.
    logApp.info('Error when trying to kill a session', { error });
  }
};

/**
 * Stream connections held for a user on this node.
 *
 * A connection authenticates once, when it opens, and then serves events for up to a day on that
 * decision. Its user is then resolved again by refreshStreamUser before each batch of events: a
 * stream closes itself at its next batch once its user no longer exists (deleted or merged away)
 * or its account is no longer active, but not before.
 *
 * `broadcastClients` is process memory, so this only ever sees the connections opened against the
 * node it runs on. Making it exhaustive across a cluster would need a pub/sub round trip; the
 * callers that matter run on a platform at rest, where there is no open connection to miss.
 */
export const userStreamConnections = (userId) => {
  return Object.values(broadcastClients).filter((client) => client.userId === userId);
};

export const closeUserStreamConnections = (userId) => {
  const clients = userStreamConnections(userId);
  clients.forEach((client) => client.close());
  return clients.length;
};

// The origin computed at connection is kept, except what describes the current groups and organizations of the user
const refreshStreamUserOrigin = (origin, user) => ({
  ...origin,
  group_ids: user.groups?.map((g) => g.internal_id) ?? [],
  organization_ids: user.organizations?.map((o) => o.internal_id) ?? [],
});

/**
 * Resolve again, from the platform users cache, the user a stream connection serves events for.
 *
 * A connection serves events for up to a day, but its user can change in the meantime (groups,
 * organizations, markings, capabilities, service account status, account locked...). Without this,
 * a stream would keep filtering events with the user as it was when the connection opened.
 * The request and the context are updated in place.
 * Internal users (SYSTEM_USER of legacy public streams) never change and are returned as is.
 *
 * isPublicUser: the stream is served for the user configured on a public stream, not for an authenticated
 * requester. Its account status is then not checked, as it is not when the public stream is opened.
 *
 * Returns { user, isRightsChanged }, or { error } when the stream can no longer be served:
 * the user no longer exists, its account is no longer active, or, for an applicant (opencti-applicant-id),
 * the user who authenticated can no longer impersonate it.
 * isRightsChanged tells whether the user changed since the previous resolution: what the connection already
 * resolved with the previous user must then be checked again. The first resolution only takes the reference,
 * as nothing was resolved for the connection before it.
 */
export const refreshStreamUser = async (req, { isPublicUser = false } = {}) => {
  const { context, user } = req;
  // The applicant is impersonated by the user who authenticated, which must still be allowed to do it
  const realAuthenticationId = user.origin?.real_authentication_id;
  if (realAuthenticationId && realAuthenticationId !== user.id) {
    const realUser = await resolveUserByIdFromCache(context, realAuthenticationId);
    const isRealUserActive = realUser && (INTERNAL_USERS[realUser.id] || isUserAccountActive(realUser));
    if (!isRealUserActive || !isBypassUser(realUser)) {
      return { error: 'the user impersonating the applicant no longer exists, is no longer active or lost the bypass capability' };
    }
  }
  if (INTERNAL_USERS[user.id]) {
    return { user, isRightsChanged: false };
  }
  const cachedUser = await resolveUserByIdFromCache(context, user.id);
  if (!cachedUser) {
    return { error: 'the user no longer exists' };
  }
  // Same check as on any other request (locked, disabled or expired account), which matters most for a leaked token
  if (!isPublicUser && !isUserAccountActive(cachedUser)) {
    return { error: 'the account of the user is no longer active' };
  }
  // A stream authenticated by a session ends with it, when the session reaches its maximum lifetime
  if (!isPublicUser && await endStreamSessionOverMaxLifetime(context, req)) {
    return { error: 'the session of the user reached its maximum lifetime' };
  }
  const settings = await getEntityFromCache(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const isInsidePlatformOrganization = isUserInPlatformOrganization(cachedUser, settings);
  // The users cache gives a new object for a user whenever it changes: comparing them catches any change
  // that can affect access, including through attributes added to the access checks later.
  // The platform organization is a setting: changing it does not reload the users.
  const previous = req.streamUserReference;
  const isRightsChanged = previous !== undefined
    && (previous.cachedUser !== cachedUser || previous.isInsidePlatformOrganization !== isInsidePlatformOrganization);
  req.streamUserReference = { cachedUser, isInsidePlatformOrganization };
  const refreshedUser = user.origin ? { ...cachedUser, origin: refreshStreamUserOrigin(user.origin, cachedUser) } : cachedUser;
  // For a public stream, the context user is the requester (if any), not the user the stream is served for
  if (context.user?.id === refreshedUser.id) {
    context.user = refreshedUser;
  }
  context.user_inside_platform_organization = isInsidePlatformOrganization;
  req.user = refreshedUser;
  return { user: refreshedUser, isRightsChanged };
};

// Who a stream is served for: the public user configured on a public stream, else the requester
const computeStreamServedUserKey = (collection) => {
  return collection?.stream_public ? `public:${collection.stream_public_user_id ?? ''}` : 'requester';
};

const createBroadcastClient = (channel) => {
  return {
    id: channel.id,
    userId: channel.userId,
    expirationTime: channel.expirationTime,
    setLastEventId: (id) => channel.setLastEventId(id),
    close: () => channel.close(),
    sendEvent: async (eventId, topic, event) => {
      await channel.sendEvent(eventId, topic, event);
    },
    sendConnected: async (streamInfo) => channel.sendEvent(undefined, 'connected', streamInfo),
  };
};

export const authenticate = async (req, res, next) => {
  try {
    const context = await createAuthenticatedContext(req, res, 'stream');
    if (context.user) {
      const otpStatus = checkOTPValidationStatus(context);
      if (otpStatus !== OTPValidationStatus.VALID) {
        switch (otpStatus) {
          case OTPValidationStatus.ACTIVATION_REQUIRED:
            res.statusMessage = 'You must activate your two-factor authentication to access this resource';
            break;
          case OTPValidationStatus.VALIDATION_REQUIRED:
            res.statusMessage = 'You must validate your two-factor authentication to access this resource';
            break;
          default:
            res.statusMessage = 'You are not authenticated, please check your credentials';
            break;
        }
        sendErrorStatus(req, res, 401);
        return;
      }
      // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
      // so validate the draft context explicitly before it is used by the stream processor.
      await checkDraftInContext(context);
      req.context = context;
      req.userId = context.user.id;
      req.user = context.user;
      req.capabilities = context.user.capabilities;
      req.allowed_marking = context.user.allowed_marking;
      req.expirationTime = utcDate().add(1, 'days').toDate();
      next();
    } else {
      res.statusMessage = 'You are not authenticated, please check your credentials';
      sendErrorStatus(req, res, 401);
    }
  } catch (err) {
    // The status text reaches the client: the error itself stays in the log (NIST SP 800-53 SI-11).
    logApp.error('Error in stream authentication', { cause: err, request_id: getRequestId(res) });
    res.statusMessage = 'Error in stream';
    sendErrorStatus(req, res, 500);
  }
};

const computeUserAndCollection = async (req, res, { context, user, id }) => {
  // Global live stream only available for bypass
  if (id === DEFAULT_LIVE_STREAM) {
    if (!isUserHasCapability(user, BYPASS)) {
      res.statusMessage = 'You are not authorized, please check your credentials';
      sendErrorStatus(req, res, 401);
      return { error: res.statusMessage };
    }
    return { streamFilters: null, originFilters: null, collection: null };
  }
  const collections = await getEntitiesListFromCache(context, user, ENTITY_TYPE_STREAM_COLLECTION);
  const collection = collections.find((c) => c.id === id);
  // If collection not found
  if (!collection) {
    res.statusMessage = 'You are not authorized, please check your credentials';
    sendErrorStatus(req, res, 401);
    return { error: res.statusMessage };
  }
  // Check if collection exist and started
  if (!collection.stream_live) {
    res.statusMessage = 'This live stream is stopped';
    sendErrorStatus(req, res, 410);
    logApp.info('This live stream is stopped but still requested', { streamCollectionId: id });
    return { error: 'This live stream is stopped' };
  }
  const streamFilters = JSON.parse(collection.filters);
  const originFilters = collection.origin_filters ? JSON.parse(collection.origin_filters) : null;
  // If bypass or public stream
  if (collection.stream_public) {
    return { streamFilters, originFilters, collection };
  }
  // Access is restricted, user must be authenticated
  if (!user || !isUserHasCapability(user, TAXIIAPI)) {
    res.statusMessage = 'You are not authorized, please check your credentials';
    sendErrorStatus(req, res, 401);
    return { error: res.statusMessage };
  }
  // Access is restricted, check the current user
  const userAccessIds = computeUserMemberAccessIds(user);
  const collectionAccessIds = (collection.restricted_members ?? []).map((a) => a.id);
  if (collectionAccessIds.length > 0) { // If restrictions have been setup
    if (!isUserHasCapability(user, BYPASS) && !collectionAccessIds.some((accessId) => userAccessIds.includes(accessId))) {
      res.statusMessage = 'You are not authorized, please check your credentials';
      sendErrorStatus(req, res, 401);
      return { error: res.statusMessage };
    }
  }
  // If no marking part of filtering are accessible for the user, return
  // It's better to prevent connection instead of having no events accessible
  const objectMarkingFilters = findFiltersFromKey(streamFilters.filters, MARKING_FILTER, 'eq');
  if (objectMarkingFilters.length > 0) {
    const objectMarkingFilter = objectMarkingFilters[0];
    const userMarkings = (user.allowed_marking || []).map((m) => m.internal_id);
    const filterMarkings = objectMarkingFilter.values;
    const isUserHaveAccess = filterMarkings.some((m) => userMarkings.includes(m));
    if (!isUserHaveAccess) {
      res.statusMessage = 'You need to have access to specific markings for this live stream';
      sendErrorStatus(req, res, 401);
      return { error: res.statusMessage };
    }
  }
  return { streamFilters, originFilters, collection };
};

export const authenticateForPublic = async (req, res, next) => {
  const context = await createAuthenticatedContext(req, res, 'stream_authenticate');
  req.expirationTime = utcDate().add(1, 'days').toDate();
  const { error, collection, streamFilters, originFilters } = await computeUserAndCollection(req, res, {
    context,
    user: context.user ?? SYSTEM_USER,
    id: req.params.id,
  });
  const otpValidationStatus = checkOTPValidationStatus(context);
  if (error || (!collection?.stream_public && !context.user)) {
    res.statusMessage = 'You are not authenticated, please check your credentials';
    sendErrorStatus(req, res, 401);
  } else if (!collection?.stream_public && otpValidationStatus !== OTPValidationStatus.VALID) {
    switch (otpValidationStatus) {
      case OTPValidationStatus.ACTIVATION_REQUIRED:
        res.statusMessage = 'You must activate your two-factor authentication to access this resource';
        break;
      case OTPValidationStatus.VALIDATION_REQUIRED:
        res.statusMessage = 'You must validate your two-factor authentication to access this resource';
        break;
      default:
        res.statusMessage = 'You are not authenticated, please check your credentials';
        break;
    }
    sendErrorStatus(req, res, 401);
  } else {
    try {
      // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
      // so validate the draft context explicitly before it is used by the stream processor.
      await checkDraftInContext(context);
      const user = collection?.stream_public
        ? await resolvePublicUser(context, collection)
        : context.user;
      req.user = user;
      req.userId = user.id;
      req.capabilities = user.capabilities;
      req.allowed_marking = user.allowed_marking;
      if (collection?.stream_public) {
        const settings = await getEntityFromCache(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
        context.user_inside_platform_organization = isUserInPlatformOrganization(user, settings);
      }
    } catch (e) {
      // A caller error (public stream refused, public user misconfigured) is answered with its own status, like TAXII and CSV feeds
      if (isUserFacingError(e)) {
        // The refusal of a stream without public user is already logged once per stream; any other error is a misconfiguration to trace
        if (e.extensions?.code !== FORBIDDEN_ACCESS) {
          logApp.warn('Public stream refused', { cause: e, request_id: getRequestId(res) });
        }
        res.statusMessage = e.message;
        sendErrorStatus(req, res, e.extensions?.data?.http_status ?? 500);
        return;
      }
      logApp.error('Error in public stream configuration', { cause: e, request_id: getRequestId(res) });
      res.statusMessage = 'Public stream configuration error';
      sendErrorStatus(req, res, 500);
      return;
    }
    req.context = context;
    req.collection = collection;
    req.streamFilters = streamFilters;
    req.originFilters = originFilters;
    next();
  }
};

// Load a bounded set of missing elements, converted once to STIX, as pending entries of the resolution.
// Store objects are released when this returns: only what is needed to publish them is kept.
const loadMissingElements = async (state, ids) => {
  const { context, user, seenIds, loadedInternalIds, pending } = state;
  ids.forEach((id) => seenIds.add(id));
  const missingElements = await storeLoadByIdsWithRefs(context, user, ids, STREAM_LOAD_OPTS);
  for (let index = 0; index < missingElements.length; index += 1) {
    await doYield();
    const missingElement = missingElements[index];
    if (!loadedInternalIds.has(missingElement.internal_id)) {
      loadedInternalIds.add(missingElement.internal_id);
      // Loads also match alias ids: index the entry under them too, or a ref matching only an alias would never be walked
      const elementIds = [...extractIdsFromStoreObject(missingElement), ...(missingElement.i_aliases_ids ?? [])];
      let entry;
      if (isStixRefRelationship(missingElement.entity_type)) {
        // A ref relationship (e.g. email-message "to" email-addr, added to a container from its graph) has no STIX
        // representation: its source carries it as a *_ref(s) property. Walk its source instead, whose refs bring the
        // target first, and publish nothing for it. Looked ahead, as it only has one ref, like a relationship.
        const sourceId = missingElement.from?.standard_id ?? missingElement.fromId;
        entry = { refs: [sourceId], ids: elementIds, isLookAhead: true };
      } else {
        const stix = convertStoreToStix_2_1(missingElement);
        // Only relationships and sightings are looked ahead: they always have few refs, unlike containers
        const isLookAhead = stix.type === STIX_TYPE_RELATION || stix.type === STIX_TYPE_SIGHTING;
        entry = { message: generateCreateMessage(missingElement), stix, refs: stixRefsExtractor(stix), ids: elementIds, isLookAhead };
      }
      elementIds.forEach((id) => {
        seenIds.add(id);
        pending.set(id, entry);
      });
      state.pendingCount += 1;
    }
  }
};

/**
 * Next refs to load when the frame on top of the stack reaches a ref not loaded yet, never more than the batch size.
 *
 * The next refs of this frame come first: they are needed to walk on, so they are always loaded.
 * The batch is then completed with the refs of the relationships and sightings pending in the stack, in walk order.
 * They are walked next, so without this look-ahead each of them would load its from and to on its own.
 * Containers are never looked ahead, their members are loaded batch by batch when the walk reaches them.
 * Only the next batch size refs of each frame are scanned, and the look-ahead stops once enough elements are pending.
 */
const nextRefsToLoad = (state, stack) => {
  const ids = new Set();
  const addRefsToLoad = (refs, fromIndex) => {
    for (let index = fromIndex; index < refs.length && ids.size < RESOLUTION_BATCH_SIZE; index += 1) {
      const refId = refs[index];
      if (!state.cache.has(refId) && !state.seenIds.has(refId)) {
        ids.add(refId);
      }
    }
  };
  const top = stack[stack.length - 1];
  addRefsToLoad(top.refs, top.index);
  const lookedAhead = new Set();
  const canLookAhead = () => state.pendingCount > 0 && ids.size < RESOLUTION_BATCH_SIZE && state.pendingCount + ids.size < RESOLUTION_LOOK_AHEAD_MAX_PENDING;
  for (let level = stack.length - 1; level >= 0 && canLookAhead(); level -= 1) {
    const { refs, index: fromIndex } = stack[level];
    const toIndex = Math.min(refs.length, fromIndex + RESOLUTION_BATCH_SIZE);
    for (let index = fromIndex; index < toIndex && canLookAhead(); index += 1) {
      const entry = state.pending.get(refs[index]);
      if (entry?.isLookAhead && !lookedAhead.has(entry)) {
        lookedAhead.add(entry);
        addRefsToLoad(entry.refs, 0);
      }
    }
  }
  return Array.from(ids);
};

/**
 * Resolve the closure of missing references and hand it to onResolved, chunk by chunk.
 *
 * The closure of a large container can hold tens of thousands of elements, so it is never loaded at once:
 * elements are loaded on demand, at most app:live_stream:resolution_batch_size ids per load, and handed
 * to onResolved in chunks of the same size as soon as they are ready.
 *
 * The closure is walked depth first, element by element: an element is handed to onResolved only after all
 * its refs, including refs loaded together with it or by an ancestor and not handed yet. Only a circular
 * reference can break this order, as one element of the cycle has to come first.
 *
 * requiredRefs (from and to of a relationship) are loaded first: if one of them is not accessible,
 * the resolution is invalid and nothing is handed to onResolved.
 *
 * onResolved receives an array of { message, stix } and returns false to stop the resolution.
 * Returns false if a required ref is not accessible or if onResolved stopped the resolution.
 */
export const resolveMissingReferences = async (context, user, missingRefs, cache, onResolved, opts = {}) => {
  const { requiredRefs = [] } = opts;
  if (requiredRefs.some((id) => isEmptyField(id))) {
    return false;
  }
  // seenIds: requested or loaded ids, published or not. pending: loaded entries not walked yet, by each of their ids.
  // pendingCount: number of these entries, as pending holds each of them under all its ids.
  const state = { context, user, cache, seenIds: new Set(), loadedInternalIds: new Set(), pending: new Map(), pendingCount: 0 };
  const requiredToLoad = [...new Set(requiredRefs.filter((id) => !cache.has(id)))];
  // Loaded in slices of the batch size, all before any publication.
  // Ids already loaded by a previous slice (through another of their ids) are skipped.
  for (let index = 0; index < requiredToLoad.length; index += RESOLUTION_BATCH_SIZE) {
    const slice = requiredToLoad.slice(index, index + RESOLUTION_BATCH_SIZE).filter((id) => !state.seenIds.has(id));
    if (slice.length > 0) {
      await loadMissingElements(state, slice);
      if (slice.some((id) => !state.pending.has(id))) {
        return false;
      }
    }
  }
  let toPublish = [];
  const publish = async (isLast) => {
    if (toPublish.length === 0 || (!isLast && toPublish.length < RESOLUTION_BATCH_SIZE)) {
      return true;
    }
    const elements = toPublish;
    toPublish = [];
    return (await onResolved(elements)) !== false;
  };
  // Iterative walk, as chains of refs can be deep: each frame is an element with the index of its next ref to walk
  const stack = [{ entry: undefined, refs: [...requiredToLoad, ...missingRefs], index: 0 }];
  while (stack.length > 0) {
    await doYield();
    const frame = stack[stack.length - 1];
    if (frame.index >= frame.refs.length) {
      // All refs of the element are published, the element can be
      stack.pop();
      // Ref relationships are only walked to reach their source, they have nothing to publish
      if (frame.entry?.stix) {
        toPublish.push({ message: frame.entry.message, stix: frame.entry.stix });
        if (!(await publish(false))) {
          return false;
        }
      }
    } else {
      const refId = frame.refs[frame.index];
      const pendingEntry = state.pending.get(refId);
      if (pendingEntry) {
        pendingEntry.ids.forEach((id) => state.pending.delete(id));
        state.pendingCount -= 1;
        frame.index += 1;
        stack.push({ entry: pendingEntry, refs: pendingEntry.refs, index: 0 });
      } else if (cache.has(refId) || state.seenIds.has(refId)) {
        // Already published, currently walked (circular reference) or not accessible
        frame.index += 1;
      } else {
        // Not loaded yet: load it with the next refs of this element and the look-ahead, then walk it on the next iteration
        await loadMissingElements(state, nextRefsToLoad(state, stack));
      }
    }
  }
  return publish(true);
};

// before sending the event, sendEventWithFilteredObjectRefs removes from object_refs list all the ids of the entities the user cannot access
// By using entities in the cache to avoid reloading all of them
// And by checking the ids that are not in the cache to load only the missing ones
export const sendEventWithFilteredObjectRefs = async (
  context,
  user,
  cache,
  client,
  eventToSend,
) => {
  const { data, context: eventContext } = eventToSend.eventData;
  const isObjectRefsPatched = Array.isArray(eventContext?.patch) && Array.isArray(eventContext?.reverse_patch)
    && eventContext.reverse_patch.some((operation) => operation.path === '/object_refs' || operation.path.startsWith('/object_refs/'));
  const previous = isObjectRefsPatched ? jsonpatch.applyPatch(structuredClone(data), eventContext.reverse_patch).newDocument : undefined;
  const objectsRefs = previous?.object_refs ? [...new Set([...(data.object_refs ?? []), ...previous.object_refs])] : (data.object_refs ?? []);
  if (objectsRefs.length > 0) {
    const objectsRefsNotFoundInCache = objectsRefs.filter((ref) => !cache.has(ref));
    const objectRefsAccessibleNotFoundInCache = objectsRefsNotFoundInCache.length > 0
      ? (await elFindByIds(
          context,
          user,
          objectsRefsNotFoundInCache,
          { baseData: true, baseFields: ['internal_id', 'standard_id'], indices: READ_STIX_INDICES, toMap: true, mapWithAllIds: true })
        )
      : {};
    const isAccessibleRef = (ref) => cache.has(ref) || objectRefsAccessibleNotFoundInCache[ref] !== undefined;
    if (data.object_refs?.length > 0) {
      data.object_refs = data.object_refs.filter(isAccessibleRef);
    }
    if (previous && !objectsRefs.every(isAccessibleRef)) {
      if (previous.object_refs?.length > 0) {
        previous.object_refs = previous.object_refs.filter(isAccessibleRef);
      }
      eventToSend.eventData.context = { ...eventContext, patch: computeJsonPatch(previous, data), reverse_patch: computeJsonPatch(data, previous) };
    }
  }
  return client.sendEvent(eventToSend.eventId, eventToSend.eventType, eventToSend.eventData);
};

export const filterMergeEventSources = async (context, user, eventData) => {
  const sources = eventData.context?.sources ?? [];
  if (sources.length === 0) {
    return eventData;
  }
  const settings = await getEntityFromCache(context, user, ENTITY_TYPE_SETTINGS);
  const hasPlatformOrg = !!settings.platform_organization;
  const accessibleSources = sources.filter((source) => checkUserCanAccessStixElement(context, user, source, hasPlatformOrg));
  if (accessibleSources.length === sources.length) {
    return eventData;
  }
  const sourcesNames = accessibleSources.map((source) => extractStixRepresentative(source)).join(', ');
  const message = `merges ${eventData.data.extensions[STIX_EXT_OCTI].type} \`${sourcesNames}\` in \`${extractStixRepresentative(eventData.data)}\``;
  return { ...eventData, message, context: { ...eventData.context, sources: accessibleSources } };
};

const createSseMiddleware = () => {
  const extractQueryParameter = (req, param) => {
    const paramData = req.query[param];
    if (paramData && Array.isArray(paramData) && paramData.length > 0) {
      return paramData.at(0);
    }
    return paramData;
  };
  // Returns array of { store, stix } to avoid duplicate STIX conversions
  const initBroadcasting = async (req, res, client, processor) => {
    const broadcasterInfo = processor ? await processor.info() : {};
    let closed = false;
    const close = () => {
      if (closed) {
        return;
      }
      client.close();
      delete broadcastClients[client.id];
      unregisterConsumer(client.id).catch((err) => {
        logApp.error('[STREAM] Error during consumer unregister', { cause: err });
      });
      logApp.info(`[STREAM] Closing stream processor for ${client.id}`);
      processor.shutdown();
      closed = true;
    };
    req.on('close', close); // On closing the request
    res.on('close', close); // On closing the response
    res.writeHead(200, {
      Connection: 'keep-alive',
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-cache, no-transform', // no-transform is required for dev proxy
    });
    broadcastClients[client.id] = client;
    await client.sendConnected({ ...broadcasterInfo, connectionId: client.id });
  };
  const createSseChannel = (req, res, startId) => {
    let lastEventId = startId;
    const buildMessage = (eventId, topic, event) => {
      let message = '';
      if (eventId) {
        message += `id: ${eventId}\n`;
      }
      if (topic) {
        message += `event: ${topic}\n`;
      }
      if (event) {
        message += 'data: ';
        // Only publish the stream origin attributes
        const sanitized = event.origin ? { ...event, origin: sanitizeStreamEventOrigin(event.origin) } : event;
        const isDataTopic = eventId && topic !== 'heartbeat' && topic !== 'consumer_metrics';
        if (isDataTopic && req.user && !isUserHasCapability(req.user, KNOWLEDGE_ORGANIZATION_RESTRICT)) {
          delete sanitized.data.extensions[STIX_EXT_OCTI].granted_refs;
        }
        message += JSON.stringify(sanitized);
        message += '\n';
      }
      message += '\n';
      return message;
    };
    const channel = {
      id: generateInternalId(),
      user: req.user,
      userId: req.userId,
      expirationTime: req.expirationTime,
      allowed_marking: req.allowed_marking,
      capabilities: req.capabilities,
      setLastEventId: (id) => {
        lastEventId = id;
      },
      connected: () => !res.finished && res.writable,
      sendEvent: async (eventId, topic, event) => {
        // Write on an already terminated response
        if (res.finished || !res.writable) {
          return;
        }
        lastEventId = eventId || lastEventId;
        const message = buildMessage(eventId, topic, event);
        if (!res.write(message)) {
          logApp.debug('[STREAM] Buffer draining', { buffer: res.writableLength, limit: res.writableHighWaterMark });
          const ac = new AbortController();
          await Promise.race([
            once(res, 'drain', { signal: ac.signal }),
            once(res, 'close', { signal: ac.signal }),
          ]).finally(() => ac.abort());
        }
        res.flush();
        // Track event delivery in consumer registry (skip heartbeat and connected events)
        await trackEventDelivered(channel.id, 1, lastEventId);
      },
      close: () => {
        logApp.info('[STREAM] Closing SSE channel', { clientId: channel.userId });
        if (heartbeatInterval) clearInterval(heartbeatInterval);
        channel.expirationTime = 0;
        if (!res.finished) {
          try {
            res.end();
          } catch (e) {
            logApp.error('Stream session destroy fail', { cause: e, action: 'close', clientId: channel.userId });
          }
        }
      },
    };
    let heartbeatInProgress = false;
    const heartTimer = async () => {
      // Each pending send holds drain and close listeners on the response:
      // never start a tick while the previous one is still waiting for the consumer.
      if (heartbeatInProgress) {
        return;
      }
      heartbeatInProgress = true;
      try {
        // heartbeat must be sent to maintain the connection, followed by statistics with derived metrics.
        // Only when the last event is accessible and nothing is currently in the socket.
        if (lastEventId && res.writableLength === 0) {
          const [idTime] = lastEventId.split('-');
          const idDate = utcDate(parseInt(idTime, 10)).toISOString();
          await channel.sendEvent(lastEventId, 'heartbeat', idDate);
          const consumerInformation = await getStreamConsumerInformation(channel.id, lastEventId);
          await channel.sendEvent(lastEventId, 'consumer_metrics', consumerInformation);
        }
      } catch {
        // ignore
      } finally {
        heartbeatInProgress = false;
      }
    };
    const heartbeatInterval = setInterval(heartTimer, HEARTBEAT_PERIOD);
    return { channel, client: createBroadcastClient(channel) };
  };
  const genericStreamHandler = async (req, res) => {
    try {
      const { context } = req;
      let { user } = req;
      const paramStartFrom = extractQueryParameter(req, 'from') || req.headers.from || req.headers['last-event-id'];
      const startStreamId = convertParameterToStreamId(paramStartFrom);
      // Generic stream only available for bypass users
      if (!isUserHasCapability(user, BYPASS)) {
        res.statusMessage = 'Consume generic stream is only authorized for bypass user';
        sendErrorStatus(req, res, 401);
        return;
      }
      const { client } = createSseChannel(req, res, startStreamId);
      // Register consumer in the stream consumer registry
      await registerConsumer(client.id, DEFAULT_LIVE_STREAM, user.id, user.user_email);
      const opts = { autoReconnect: true, bufferTime: 0 };
      const processor = createStreamProcessor(user.user_email, async (elements, lastEventId) => {
        // Rights of the user can change while the stream is open
        const refreshed = await refreshStreamUser(req);
        if (refreshed.error || !isUserHasCapability(refreshed.user, BYPASS)) {
          logApp.info('[STREAM] Closing generic stream', { userId: req.userId, reason: refreshed.error ?? 'the user lost the bypass capability' });
          client.close();
          return;
        }
        user = refreshed.user;
        // Process the event messages
        for (let index = 0; index < elements.length; index += 1) {
          const { id: eventId, event, data } = elements[index];
          const instanceAccessible = await isUserCanAccessStixElement(context, user, data.data);
          if (instanceAccessible) {
            // Track processed events in the consumer registry
            await trackEventsProcessed(client.id, elements.length, lastEventId);
            await client.sendEvent(eventId, event, data);
          }
        }
        client.setLastEventId(lastEventId);
      }, opts);
      await initBroadcasting(req, res, client, processor);
      await processor.start(startStreamId);
    } catch (err) {
      logApp.error('Error in stream', { cause: err, request_id: getRequestId(res) });
      res.statusMessage = 'Error in stream';
      sendErrorStatus(req, res, 500);
    }
  };
  const manageStreamConnectionHandler = async (req, res) => {
    try {
      const { id } = req.params;
      const client = broadcastClients[id];
      if (client) {
        if (client.userId !== req.userId) {
          res.statusMessage = 'You cant access this resource';
          sendErrorStatus(req, res, 401);
        } else {
          // For retro compatibility as now server handle buffering directly
          res.json({ message: 'ok' });
        }
      } else {
        res.statusMessage = 'This is not your connection';
        sendErrorStatus(req, res, 401);
      }
    } catch (err) {
      logApp.error('Error in stream connection management', { cause: err, request_id: getRequestId(res) });
      res.statusMessage = 'Error in connection management';
      sendErrorStatus(req, res, 500);
    }
  };
  const resolveAndPublishMissingRefs = async (context, cache, channel, req, eventId, stixData) => {
    const refs = stixRefsExtractor(stixData);
    // A relationship is only published if its from and its to are accessible
    const isRelation = stixData.type === STIX_TYPE_RELATION || stixData.type === STIX_TYPE_SIGHTING;
    const requiredRefs = isRelation ? [stixData.source_ref ?? stixData.sighting_of_ref, stixData.target_ref ?? stixData.where_sighted_refs[0]] : [];
    const publishMissingInstances = async (missingInstances) => {
      for (let missingIndex = 0; missingIndex < missingInstances.length; missingIndex += 1) {
        const { message, stix: missingData } = missingInstances[missingIndex];
        if (!cache.has(missingData.id) && channel.connected()) {
          const origin = { referer: EVENT_TYPE_DEPENDENCIES };
          const content = { data: missingData, message, origin, version: EVENT_CURRENT_VERSION };
          await channel.sendEvent(eventId, EVENT_TYPE_CREATE, content);
          await trackMissingResolution(channel.id, 1, eventId);
          cache.set(missingData.id, 'hit');
        }
      }
      // Stop the resolution if the channel is disconnected
      return channel.connected();
    };
    return resolveMissingReferences(context, req.user, refs, cache, publishMissingInstances, { requiredRefs });
  };
  const resolveAndPublishDependencies = async (context, noDependencies, cache, channel, req, eventId, stix) => {
    // Resolving REFS
    const isValidResolution = await resolveAndPublishMissingRefs(context, cache, channel, req, eventId, stix);
    // Resolving CORE RELATIONS
    if (isValidResolution && noDependencies === false) {
      const allRelCallback = async (relations) => {
        const notCachedRelations = relations.filter((m) => !cache.has(m.standard_id));
        const findRelIds = notCachedRelations.map((r) => r.internal_id);
        const missingRelations = await storeLoadByIdsWithRefs(context, req.user, findRelIds, STREAM_LOAD_OPTS);
        for (let relIndex = 0; relIndex < missingRelations.length; relIndex += 1) {
          const missingRelation = missingRelations[relIndex];
          if (channel.connected()) {
            const stixRelation = convertStoreToStix_2_1(missingRelation);
            // Resolve refs
            await resolveAndPublishMissingRefs(context, cache, channel, req, eventId, stixRelation);
            // Publish relations
            const message = generateCreateMessage(missingRelation);
            const origin = { referer: EVENT_TYPE_DEPENDENCIES };
            const content = { data: stixRelation, message, origin, version: EVENT_CURRENT_VERSION };
            await channel.sendEvent(eventId, EVENT_TYPE_CREATE, content);
            await trackMissingResolution(channel.id, 1, eventId);
            cache.set(stixRelation.id, 'hit');
          }
        }
        // Return channel status to stop the iteration if channel is disconnected
        return channel.connected();
      };
      const allRelOptions = {
        fromOrToId: stix.extensions[STIX_EXT_OCTI].id,
        indices: [READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_INDEX_STIX_SIGHTING_RELATIONSHIPS],
        callback: allRelCallback,
      };
      const relationTypes = [ABSTRACT_STIX_CORE_RELATIONSHIP, STIX_SIGHTING_RELATIONSHIP];
      await fullRelationsList(context, req.user, relationTypes, allRelOptions);
    }
    return isValidResolution;
  };
  const isFiltersEntityTypeMatch = (filters, type) => {
    let match = false;
    const matches = [];
    const fromAllTypes = [type, ...getParentTypes(type)];
    const entityTypeFilters = findFiltersFromKey(filters.filters, 'entity_type', 'eq');
    const entityTypeFilter = entityTypeFilters.length > 0 ? entityTypeFilters[0] : undefined;
    const entityTypeFilterValues = entityTypeFilter?.values ?? [];
    for (const id of entityTypeFilterValues) {
      // consider the operator
      if (entityTypeFilter.operator === 'not_eq') {
        if (!fromAllTypes.includes(id)) {
          matches.push(true);
        } else {
          matches.push(false);
        }
      } else if (fromAllTypes.includes(id)) { // operator = 'eq'
        matches.push(true);
      } else {
        matches.push(false);
      }
      // consider the mode
      if (entityTypeFilter.mode === 'and') {
        if (!matches.includes(false)) {
          match = true;
        }
      } else if (matches.includes(true)) { // mode = 'or'
        match = true;
      }
    }
    return match;
  };
  const publishRelationDependencies = async (context, noDependencies, cache, channel, req, streamFilters, element) => {
    const { user } = req;
    const { id: eventId, data: eventData } = element;
    const { type, data: stix, message } = eventData;
    // First verify the user has access to this relation's markings/organizations.
    // This relation comes from the raw stream event and was not filtered by isStixMatchFilterGroup
    // (isCurrentlyVisible was false), so we must explicitly check access rights here.
    const isRelationAccessible = await isUserCanAccessStixElement(context, user, stix);
    if (!isRelationAccessible) {
      return;
    }
    const isRel = stix.type === 'relationship';
    const fromId = isRel ? stix.source_ref : stix.sighting_of_ref;
    const toId = isRel ? stix.target_ref : stix.where_sighted_refs[0];
    // Pre-filter by type to prevent resolutions as much as possible.
    const entityTypeFilters = findFiltersFromKey(streamFilters.filters, 'entity_type', 'eq');
    if (entityTypeFilters.length > 0 && entityTypeFilters[0].values.length > 0) {
      const fromType = isRel ? stix.extensions[STIX_EXT_OCTI].source_type : stix.extensions[STIX_EXT_OCTI].sighting_of_type;
      const matchingFrom = isFiltersEntityTypeMatch(streamFilters, fromType);
      const toType = isRel ? stix.extensions[STIX_EXT_OCTI].target_type : stix.extensions[STIX_EXT_OCTI].where_sighted_types[0];
      const matchingTo = isFiltersEntityTypeMatch(streamFilters, toType);
      if (!matchingFrom && !matchingTo) {
        return;
      }
    }
    const [fromStix, toStix] = await Promise.all([stixLoadById(context, user, fromId, STREAM_LOAD_OPTS), stixLoadById(context, user, toId, STREAM_LOAD_OPTS)]);
    if (fromStix && toStix) {
      // As we resolved at now, data can be deleted now.
      // We are force to resolve because stream cannot contain all dependencies on each event.
      // No eventContext for dependency checks (we only check entity visibility, not attribute changes)
      const isFromVisible = await isStixMatchFilterGroup(context, user, fromStix, streamFilters);
      const isToVisible = await isStixMatchFilterGroup(context, user, toStix, streamFilters);
      if (isFromVisible || isToVisible) {
        await resolveAndPublishDependencies(context, noDependencies, cache, channel, req, eventId, stix);
        // From or to are visible, consider it as a dependency
        const origin = { referer: EVENT_TYPE_DEPENDENCIES };
        const content = { data: stix, message, origin, version: EVENT_CURRENT_VERSION };
        await channel.sendEvent(eventId, type, content);
        await trackMissingResolution(channel.id, 1, eventId);
      }
    }
  };
  const convertParameterToDate = (param) => {
    if (!param || typeof param !== 'string') {
      return undefined;
    }
    if (param === '0' || param === '0-0') {
      return FROM_START_STR;
    }
    const isFromEventFormat = param.includes('-') && param.split('-').length === 2;
    if (isFromEventFormat) {
      const [timestamp] = param.split('-');
      return utcDate(parseInt(timestamp, 10)).toISOString();
    }
    const streamStartDate = utcDate(param);
    if (streamStartDate.isValid()) {
      return streamStartDate.toISOString();
    }
    return undefined;
  };
  const convertParameterToStreamId = (param) => {
    if (!param || typeof param !== 'string') {
      return undefined;
    }
    if (param === '0' || param === '0-0') {
      return '0-0';
    }
    const isFromEventFormat = param.includes('-') && param.split('-').length === 2;
    if (isFromEventFormat) {
      return param;
    }
    const startFrom = utcDate(param);
    if (startFrom.isValid()) {
      return `${startFrom.valueOf()}-0`;
    }
    return undefined;
  };

  const liveStreamHandler = async (req, res) => {
    const { id } = req.params;
    try {
      const cache = new LRUCache({ max: MAX_CACHE_SIZE, ttl: MAX_CACHE_TIME });
      const { context } = req;
      let { user } = req;
      // If stream is starting after, we need to use the main database to catchup
      const paramStartFrom = extractQueryParameter(req, 'from') || req.headers.from || req.headers['last-event-id'];
      const startIsoDate = convertParameterToDate(paramStartFrom);
      const startStreamId = convertParameterToStreamId(paramStartFrom);
      const recoverToParameter = extractQueryParameter(req, 'recover') || req.headers.recover || req.headers['recover-date'];
      const recoverIsoDate = convertParameterToDate(recoverToParameter);
      const recoverStreamId = convertParameterToStreamId(recoverToParameter);
      const noDependencies = (req.query['no-dependencies'] || req.headers['no-dependencies'] || req.query['no-relationships'] || req.headers['no-relationships']) === 'true';
      const publishDependencies = noDependencies === false;
      const noDelete = (req.query['listen-delete'] || req.headers['listen-delete']) === 'false';
      const publishDeletion = noDelete === false;
      const withInferences = (req.query['with-inferences'] || req.headers['with-inferences']) === 'true';
      const streamQueryIndices = [...queryIndices];
      if (withInferences) {
        streamQueryIndices.push(READ_INDEX_INFERRED_ENTITIES, READ_INDEX_INFERRED_RELATIONSHIPS);
      }

      let { streamFilters, originFilters, collection } = req;

      // Create channel.
      const { channel, client } = createSseChannel(req, res, startStreamId);

      try {
        // Register consumer in the stream consumer registry
        await registerConsumer(client.id, id, user.id, user.user_email);
        // If empty start date, stream all results corresponding to the filters
        // We need to fetch from this start date until the stream existence
        if (isNotEmptyField(recoverIsoDate) && isEmptyField(startIsoDate)) {
          throw UnsupportedError('Recovery mode is only possible with a start date.');
        }
        // Init stream and broadcasting
        let error;
        // Who the stream is served for is decided when it opens (see authenticateForPublic)
        const isPublicUser = collection?.stream_public === true;
        const openedServedUserKey = computeStreamServedUserKey(collection);
        const closeStream = (reason) => {
          error = reason;
          logApp.info('[STREAM] Closing live stream', { streamCollectionId: id, userId: req.userId, reason });
          channel.close();
          return false;
        };
        // The user (groups, organizations, service account...) and the collection can change while the stream is open.
        // Both are resolved again and the access to the stream checked again before each batch of events, live or recovered.
        // Returns false, with the stream closed, if the stream cannot be served anymore.
        const refreshStreamAccess = async () => {
          if (error) {
            return false;
          }
          const refreshed = await refreshStreamUser(req, { isPublicUser });
          if (refreshed.error) {
            return closeStream(refreshed.error);
          }
          user = refreshed.user;
          if (refreshed.isRightsChanged) {
            // Elements in cache are trusted as already published and accessible: they must be checked again with the new rights
            cache.clear();
          }
          const newComputed = await computeUserAndCollection(req, res, { id, user, context });
          if (newComputed.error) {
            error = newComputed.error;
            return false;
          }
          // Made public or private, or served for another public user: the stream would keep serving the user it opened with
          if (computeStreamServedUserKey(newComputed.collection) !== openedServedUserKey) {
            return closeStream('the public access of the stream changed');
          }
          streamFilters = newComputed.streamFilters;
          originFilters = newComputed.originFilters;
          collection = newComputed.collection;
          return true;
        };
        const userEmail = user.user_email;
        const opts = { autoReconnect: true, bufferTime: 0 };
        const processor = createStreamProcessor(userEmail, async (elements, lastEventId) => {
          // Default Live collection doesn't have a stored Object associated
          if (await refreshStreamAccess() && (!collection || collection.stream_live)) {
            // Process the stream elements
            for (let index = 0; index < elements.length; index += 1) {
              const element = elements[index];
              const { id: eventId, event, data: eventData } = element;
              const { type, data: stix, version: eventVersion, context: evenContext, event_id } = eventData;
              const updateTime = stix.extensions[STIX_EXT_OCTI]?.updated_at ?? now();
              eventData.event_id = event_id ?? streamEventId(updateTime, index);
              const isRelation = stix.type === 'relationship' || stix.type === 'sighting';
              // New stream support only v4+ events.
              const isCompatibleVersion = parseInt(eventVersion ?? '0', 10) >= 4;
              if (isCompatibleVersion) {
                // Check for inferences
                const elementInternalId = stix.extensions[STIX_EXT_OCTI].id;
                const isInferredData = stix.extensions[STIX_EXT_OCTI].is_inferred;
                const elementType = stix.extensions[STIX_EXT_OCTI].type;
                if (!isInferredData || (isInferredData && withInferences)) {
                  // Build event context for has_changed/not_has_changed filter evaluation
                  const eventContext = type === EVENT_TYPE_UPDATE
                    ? buildFilterEventContext(eventData)
                    : type === EVENT_TYPE_CREATE
                      ? { changedAttributes: [], isCreation: true }
                      : undefined;
                  const isCurrentlyVisible = await isStixMatchFilterGroup(context, user, stix, streamFilters, eventContext);
                  // Only main-event publications are gated by origin. Dependency/container fallbacks
                  // are intentionally left ungated (they target related data lacking real origin).
                  const isOriginVisible = isOriginMatchFilterGroup(eventData, originFilters);
                  if (type === EVENT_TYPE_UPDATE) {
                    const { newDocument: previous } = jsonpatch.applyPatch(structuredClone(stix), evenContext.reverse_patch);
                    const isPreviouslyVisible = await isStixMatchFilterGroup(context, user, previous, streamFilters, eventContext);
                    if (isPreviouslyVisible && !isCurrentlyVisible && publishDeletion) { // No longer visible
                      if (isOriginVisible) {
                        // If the user no longer has access to the entity, we need to remove the context
                        // and replace the (now-restricted) current data with the previous, already-visible
                        // document, to avoid leaking the post-update state (e.g. new markings, changed fields)
                        const deleteEventData = { ...eventData, data: previous, context: {} };
                        await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: EVENT_TYPE_DELETE, eventData: deleteEventData });
                        cache.set(stix.id, 'hit');
                      }
                    } else if (!isPreviouslyVisible && isCurrentlyVisible) { // Newly visible
                      if (isOriginVisible) {
                        const isValidResolution = await resolveAndPublishDependencies(context, noDependencies, cache, channel, req, eventId, stix);
                        if (isValidResolution) {
                          // If the user didn't have access to the element before the update
                          // we need to remove the context from the create event to avoid leaking information on the update context
                          const createEventData = { ...eventData, context: {} };
                          await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: EVENT_TYPE_CREATE, eventData: createEventData });
                          cache.set(stix.id, 'hit');
                        }
                      }
                    } else if (isCurrentlyVisible) { // Just an update
                      const userHasAccessToUpdateEvent = isOriginVisible ? await isUserCanAccessStreamUpdateEvent(user, eventData) : false;
                      if (isOriginVisible && userHasAccessToUpdateEvent) {
                        const isValidResolution = await resolveAndPublishDependencies(context, noDependencies, cache, channel, req, eventId, stix);
                        if (isValidResolution) {
                          await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: event, eventData });
                          cache.set(stix.id, 'hit');
                        }
                      }
                    } else if (isRelation && publishDependencies) { // Update but not visible - relation type
                      // In case of relationship publication, from or to can be related to something that
                      // is part of the filtering. We can consider this as dependencies
                      await publishRelationDependencies(context, noDependencies, cache, channel, req, streamFilters, element);
                    } else if (!isStixDomainObjectContainer(elementType)) { // Update but not visible - entity type
                      // If entity is not a container, it can be part of a container that is authorized by the filters
                      // If it's the case, the element must be published
                      // But first, verify the user has access to this element (markings, organizations, etc.)
                      // isCurrentlyVisible=false could be due to filter mismatch OR marking restriction;
                      // we must not send data the user is not allowed to see.
                      const isAccessible = await isUserCanAccessStixElement(context, user, stix);
                      if (isAccessible) {
                        // So we need to list the containers with stream filters restricted through type and the connected element rel
                        const queryOptions = await convertFiltersToQueryOptions(streamFilters, {
                          defaultTypes: [ENTITY_TYPE_CONTAINER], // Looking only for containers
                          extraFilters: [{ key: [buildRefRelationKey(RELATION_OBJECT)], values: [elementInternalId] }], // Connected rel
                        });
                        const countRelatedContainers = await elCount(context, user, streamQueryIndices, queryOptions);
                        // At least one container is matching the filter, so publishing the event
                        if (countRelatedContainers > 0) {
                          await resolveAndPublishMissingRefs(context, cache, channel, req, eventId, stix);
                          await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: event, eventData });
                          cache.set(stix.id, 'hit');
                        }
                      }
                    }
                  } else if (isCurrentlyVisible) {
                    if (isOriginVisible) {
                      if (type === EVENT_TYPE_DELETE) {
                        if (publishDeletion) {
                          await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: event, eventData });
                          cache.set(stix.id, 'hit');
                        }
                      } else { // Create and merge
                        const isValidResolution = await resolveAndPublishDependencies(context, noDependencies, cache, channel, req, eventId, stix);
                        if (isValidResolution) {
                          const eventToSend = type === EVENT_TYPE_MERGE ? await filterMergeEventSources(context, user, eventData) : eventData;
                          await sendEventWithFilteredObjectRefs(context, user, cache, client, { eventId, eventType: event, eventData: eventToSend });
                          cache.set(stix.id, 'hit');
                        }
                      }
                    }
                  } else if (isRelation && publishDependencies) { // Not an update and not visible
                    // In case of relationship publication, from or to can be related to something that
                    // is part of the filtering. We can consider this as dependencies
                    await publishRelationDependencies(context, noDependencies, cache, channel, req, streamFilters, element);
                  }
                }
                // Track processed events in the consumer registry
                await trackEventsProcessed(client.id, elements.length, lastEventId);
              }
            }
          }
          channel.setLastEventId(lastEventId);
        }, opts);
        await initBroadcasting(req, res, client, processor);
        // After recovery start the stream listening
        const startMessage = startStreamId ? `${startStreamId} / ${startIsoDate}` : 'now';
        const recoveringMessage = recoverIsoDate ? ` - recovering to ${recoverIsoDate}` : '';
        logApp.info(`[STREAM] Listening stream ${id} from ${startMessage}${recoveringMessage}`);
        // Start recovery if needed
        const isRecoveryMode = isNotEmptyField(recoverIsoDate) && utcDate(recoverIsoDate).isAfter(startIsoDate);
        // Origin filters can only match against the live event envelope; Elasticsearch does not
        // store the original origin so a recovery would either flood the consumer with un-filtered
        // historical data (security/contract violation) or drop everything (useless work).
        // We bypass the recovery entirely and let the consumer know via an explicit SSE event.
        const isOriginFilteredStream = isFilterGroupNotEmpty(originFilters);
        const skipRecoveryForOriginFilters = isRecoveryMode && isOriginFilteredStream;
        if (skipRecoveryForOriginFilters) {
          logApp.warn('[STREAM] Skipping Elasticsearch recovery because origin_filters is set on this stream', { streamCollectionId: id });
          if (channel.connected()) {
            await channel.sendEvent(streamEventId(utcDate().toDate()), 'no-recover', {
              stream: id,
              message: 'Recovery from history is disabled on streams configured with origin filters; resuming from live events only.',
              resume_from: recoverStreamId,
            });
          }
        }
        if (isRecoveryMode && !skipRecoveryForOriginFilters) {
          // The recovery lists the elements matching the filters of the stream when it starts
          const recoveryFiltersKey = JSON.stringify(streamFilters);
          // noinspection UnnecessaryLocalVariableJS
          const queryCallback = async (elements) => {
            // Recovery can be long: stop it as soon as the stream cannot be served anymore
            if (!(await refreshStreamAccess())) {
              return false;
            }
            // Filters changed since the recovery started: what it lists must match the current ones to be published
            const isFiltersChanged = JSON.stringify(streamFilters) !== recoveryFiltersKey;
            // Elements are loaded with the refreshed user, so the ones no longer accessible are not published
            const workingElementsIds = elements.filter((e) => !cache.has(e.standard_id)).map((e) => e.internal_id);
            const instances = await storeLoadByIdsWithRefs(context, user, workingElementsIds, STREAM_LOAD_OPTS);
            for (let index = 0; index < instances.length; index += 1) {
              const instance = instances[index];
              const stixData = convertStoreToStix_2_1(instance);
              if (isFiltersChanged && !(await isStixMatchFilterGroup(context, user, stixData, streamFilters))) {
                continue;
              }
              const stixUpdatedAt = stixData.extensions[STIX_EXT_OCTI].updated_at;
              const eventId = streamEventId(stixUpdatedAt);
              if (channel.connected()) {
                // publish missing dependencies if needed
                const isValidResolution = await resolveAndPublishDependencies(context, noDependencies, cache, channel, req, eventId, stixData);
                // publish element
                if (isValidResolution && !cache.has(stixData.id)) {
                  const message = generateCreateMessage(instance);
                  const origin = { referer: EVENT_TYPE_INIT };
                  const eventData = { data: stixData, message, origin, version: EVENT_CURRENT_VERSION };
                  await channel.sendEvent(eventId, EVENT_TYPE_CREATE, eventData);
                  cache.set(stixData.id, 'hit');
                }
              } else {
                return channel.connected();
              }
            }
            return channel.connected();
          };
          const queryOptions = await convertFiltersToQueryOptions(streamFilters, {
            defaultTypes: [STIX_CORE_RELATIONSHIPS, STIX_SIGHTING_RELATIONSHIP, ABSTRACT_STIX_OBJECT],
            after: startIsoDate,
            before: recoverIsoDate,
          });
          queryOptions.callback = queryCallback;
          await elList(context, user, streamQueryIndices, queryOptions);
        }
        // Start the live stream processor after successful recovery (or if no recovery was needed).
        const processorStartId = isRecoveryMode ? recoverStreamId : startStreamId;
        // The recovery may have closed the stream, do not start listening for nothing
        if (error) {
          return;
        }
        // noinspection ES6MissingAwait
        await processor.start(processorStartId);
      } catch (err) {
        // The client went away while the stream was processing: nobody is left to send the error to
        if (isClientAbort(err)) {
          logApp.info('[STREAM] Client disconnected during processing', { cause: err, id, type: 'live' });
          return;
        }
        const requestId = getRequestId(res);
        logApp.error('[STREAM] Processing error', { cause: err, id, type: 'live', request_id: requestId });
        if (channel.connected()) {
          await channel.sendEvent(undefined, 'error', { stream: id, message: safeErrorMessage(err), request_id: requestId });
        }
      }
    } catch (e) {
      if (isClientAbort(e)) {
        logApp.info('[STREAM] Client disconnected during initialization', { cause: e, id, type: 'live' });
        return;
      }
      logApp.error('[STREAM] Initialization error', { cause: e, id, type: 'live' });
      sendErrorStatus(req, res, 500);
    }
  };
  // Start periodic flush of consumer metrics to Redis
  return {
    shutdown: () => {
      Object.values(broadcastClients).forEach((c) => c.close());
    },
    applyMiddleware: ({ app }) => {
      app.get(`${basePath}/stream`, authenticate, genericStreamHandler);
      app.get(`${basePath}/stream/:id`, authenticateForPublic, liveStreamHandler);
      app.post(`${basePath}/stream/connection/:id`, authenticate, manageStreamConnectionHandler);
    },
  };
};

export default createSseMiddleware;
