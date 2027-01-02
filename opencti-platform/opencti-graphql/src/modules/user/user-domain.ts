import bcrypt from 'bcryptjs';
import passport from 'passport';
import validator from 'validator';
import * as R from 'ramda';
import { uniq } from 'ramda';
import { v4 as uuid } from 'uuid';
import { DateTime } from 'luxon';
import * as crypto from 'crypto';
import conf, {
  ACCOUNT_STATUS_ACTIVE,
  ACCOUNT_STATUS_EXPIRED,
  ACCOUNT_STATUS_LOCKED,
  ACCOUNT_STATUSES,
  BUS_TOPICS,
  DATATABLE_COLUMNS_FEATURE_FLAG,
  DEFAULT_ACCOUNT_STATUS,
  ENABLED_DEMO_MODE,
  getRequestAuditHeaders,
  logApp,
} from '../../config/conf';
import {
  AuthenticationFailure,
  ConfigurationError,
  DatabaseError,
  DraftLockedError,
  ForbiddenAccess,
  FunctionalError,
  PasswordChangeRequired,
  UnsupportedError,
  ValidationError,
} from '../../config/errors';
import { checkDateDisplayInput } from '../../utils/dateDisplay';
import { ipMatchesWhitelist, isUserExcluded } from '../../http/ipWhitelistMiddleware';
import { addCacheForEntity, getEntitiesListFromCache, getEntitiesMapFromCache, getEntityFromCache } from '../../database/cache';
import { checkApiBasicAuthAllowed, checkApiBasicAuthTwoFactor, warnApiBasicAuthTwoFactor } from './user-basic-auth';
import { elLoadBy, elRawDeleteByQuery, elRawUpdateByQuery } from '../../database/engine';
import { createEntity, createRelation, deleteElementById, deleteRelationsByFromAndTo, patchAttribute, updateAttribute, updatedInputsToData } from '../../database/middleware';
import {
  type EntityOptions,
  fullEntitiesList,
  fullEntitiesThoughAggregationConnection,
  fullEntitiesThroughRelationsToList,
  fullRelationsList,
  internalFindByIds,
  internalFindByIdsMapped,
  internalLoadById,
  pageEntitiesConnection,
  pageRegardingEntitiesConnection,
  type RelationOptions,
  storeLoadById,
} from '../../database/middleware-loader';
import { delEditContext, notify, publishCacheResetEvent, setEditContext } from '../../database/redis';
import { endSessionByRawId, isSessionOverMaxLifetime, killOtherUserSessions, killUserSessions, killUserSessionsOverLimit } from '../../database/session';
import {
  buildPagination,
  isEmptyField,
  isNotEmptyField,
  READ_INDEX_INTERNAL_OBJECTS,
  READ_INDEX_STIX_DOMAIN_OBJECTS,
  READ_RELATIONSHIPS_INDICES,
  UPDATE_OPERATION_ADD,
  UPDATE_OPERATION_REMOVE,
  UPDATE_OPERATION_REPLACE,
} from '../../database/utils';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import { publishUserAction, type UserLockSource } from '../../listener/UserActionListener';
import { authorizedMembers } from '../../schema/attribute-definition';
import { ABSTRACT_INTERNAL_RELATIONSHIP, ABSTRACT_STIX_DOMAIN_OBJECT, OPENCTI_ADMIN_UUID } from '../../schema/general';
import { generateStandardId, getInstanceIds } from '../../schema/identifier';
import { lockResources } from '../../lock/master-lock';
import { getDraftContext } from '../../utils/draftContext';
import { ENTITY_TYPE_CAPABILITY, ENTITY_TYPE_GROUP, ENTITY_TYPE_ROLE, ENTITY_TYPE_SETTINGS } from '../../schema/internalObject';
import { getTokensUsage, updateTokenUsage } from '../../database/redis/token_usage';
import {
  isInternalRelationship,
  RELATION_ACCESSES_TO,
  RELATION_HAS_CAPABILITY,
  RELATION_HAS_CAPABILITY_IN_DRAFT,
  RELATION_HAS_ROLE,
  RELATION_MEMBER_OF,
  RELATION_PARTICIPATE_TO,
} from '../../schema/internalRelationship';
import { ENTITY_TYPE_IDENTITY_INDIVIDUAL } from '../../schema/stixDomainObject';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../schema/stixMetaObject';
import {
  type AuthorizedMember,
  buildUserOrganizationRestrictedFiltersOptions,
  BYPASS,
  CAPABILITIES_IN_DRAFT_NAMES,
  DEFAULT_INVALID_CONF_VALUE,
  enforceEnableFeatureFlag,
  executionContext,
  FilterMembersMode,
  filterMembersUsersWithUsersOrgs,
  findAllMembersWithOrgaRestriction,
  findMembersPaginatedWithOrgaRestriction,
  INTERNAL_USERS,
  INTERNAL_USERS_WITHOUT_REDACTED,
  isBypassUser,
  isOnlyOrgaAdmin,
  isUserAccountActive,
  isUserAccountExpired,
  isUserHasCapability,
  type ParticipantWithOrgIds,
  REDACTED_USER,
  SETTINGS_SET_ACCESSES,
  SYSTEM_USER,
  VIRTUAL_ORGANIZATION_ADMIN,
} from '../../utils/access';
import { ASSIGNEE_FILTER, CREATOR_FILTER, PARTICIPANT_FILTER } from '../../utils/filtering/filtering-constants';
import { now, utcDate } from '../../utils/format';
import { addGroup } from '../../domain/grant';
import { defaultMarkingDefinitionsFromGroups, findDefaultIngestionGroups, findGroupPaginated as findGroups } from '../../domain/group';
import { addIndividual } from '../../domain/individual';
import { type BasicStoreEntityOrganization, ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
import { type BasicStoreEntityWorkspace, ENTITY_TYPE_WORKSPACE } from '../workspace/workspace-types';
import { addFilter, booleanTrueFilter, extractFilterKeys } from '../../utils/filtering/filtering-utils';
import { testFilterGroup, testStringFilter } from '../../utils/filtering/boolean-logic-engine';
import { computeUserEffectiveConfidenceLevel } from '../../utils/confidence-level';
import { STATIC_NOTIFIER_EMAIL, STATIC_NOTIFIER_UI } from '../notifier/notifier-statics';
import { cleanMarkings } from '../../utils/markingDefinition-utils';
import {
  type EditContext,
  type EditInput,
  EditOperation,
  type Filter,
  FilterMode,
  type InternalRelationshipAddInput,
  OrderingMode,
  type QueryBookmarksArgs,
  type QueryAssigneesArgs,
  type QueryCreatorsArgs,
  type QueryParticipantsArgs,
  type QueryRolesArgs,
  type SendUserMailInput,
  TokenDuration,
  UnitSystem,
  type UserAddInput,
  type UserLoginInput,
  type UserOtpActivationInput,
  type UserOtpLoginInput,
  type UserRolesArgs,
  type UserTokenAddInput,
} from '../../generated/graphql';
import type Express from 'express';
import type { JWTPayload } from 'jose';
import type { AuthContext, AuthUser, UserApiToken, UserCapability, UserOrigin } from '../../types/user';
import type {
  BasicCapabilityEntity,
  BasicGroupEntity,
  BasicStoreBase,
  BasicStoreEntity,
  BasicStoreObject,
  BasicStoreEntityMarkingDefinition,
  BasicStoreRelation,
  StoreEntity,
  StoreMarkingDefinition,
} from '../../types/store';
import { apiTokens, AVAILABLE_LANGUAGES, ENTITY_TYPE_USER, type BasicStoreEntityUser, type StoreEntityUser, type UserBookmark } from './user-types';
import type { BasicStoreEntityEmailTemplate } from '../emailTemplate/emailTemplate-types';
import type { BasicStoreEntityDraftWorkspace } from '../draftWorkspace/draftWorkspace-types';
import type { BasicStoreSettings } from '../../types/settings';
import type { Group } from '../../types/group';
import type { ProviderUserInfo } from '../authenticationProvider/providers-configuration';
import { DRAFT_STATUS_OPEN } from '../draftWorkspace/draftStatuses';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../draftWorkspace/draftWorkspace-types';
import { addCapabilitiesInDraftUpdatedCount, addServiceAccountIntoUserCount, addUserEmailSendCount, addUserIntoServiceAccountCount } from '../../manager/telemetryManager';
import { checkEnterpriseEdition } from '../../enterprise-edition/ee';
import { ENTITY_TYPE_EMAIL_TEMPLATE } from '../emailTemplate/emailTemplate-types';
import { doYield } from '../../utils/eventloop-utils';
import { disablePublicSharingForDeletedUser } from '../dataSharing/dataSharing-utils';
import { deleteAllIngestionDeduplicationRulesForUser } from '../ingestionDeduplication/ingestionDeduplicationRule-domain';
import type { LockedUserEmailData } from '../emailTemplate/emailTemplate-render';
import { sendEmailTemplateToRecipient } from '../emailTemplate/emailTemplate-send';
import { totp } from '../../utils/totp';
import { pushAll } from '../../utils/arrayUtil';
import { USER_MERGED_INTO_FIELD } from '../userMerge/userMerge-types';
import { verifyXtmJwt, isOwnIssuer } from '../../domain/xtm-auth';
import { getSettings } from '../../domain/settings';
import { clearLocalAuthLockout, isLocalAuthLockedError, loadLocalAuthLockout } from '../../domain/local-auth-lockout';
import {
  EnvStrategyType,
  getConfigurationAdminEmail,
  getConfigurationAdminPassword,
  getConfigurationAdminToken,
  isAdminExternallyManaged,
  isAdminSecureByDefault,
  isLocalAuthForcedEnabledFromEnv,
  LOCAL_STRATEGY_IDENTIFIER,
  PROVIDERS,
} from '../authenticationProvider/providers-configuration';
import { addOrganization, organizationAdminRemoveDeletedUser } from '../organization/organization-domain';
import { logAuthInfo } from '../authenticationProvider/providers-logger';
import { hashSHA256 } from '../../utils/hash';
import { normalizeEmail } from '../../utils/email';
import { withoutUserSecrets } from './user-secrets';
import { validateViewPreferences } from './user-viewPreferences';
import { checkPasswordNotReused, computeNextPasswordHistory, consumePasswordChangeAttempt, isLocalUser, readPasswordHistoryCount } from './user-password-history';
import { getPlatformCrypto } from '../../utils/platformCrypto';
import { memoize } from '../../utils/memoize';
import { ENTITY_TYPE_DATATABLE_VIEW } from '../dataTableView/dataTableView-types';

const BEARER = 'Bearer ';
const BASIC = 'Basic ';
const PLATFORM_ORGANIZATION = 'settings_platform_organization';
const PROTECTED_USER_ATTRIBUTES = [apiTokens.name, 'external'];
const PROTECTED_EXTERNAL_ATTRIBUTES = ['user_email', 'user_name'];

type UserAuditTarget = Pick<AuthUser, 'name' | 'user_email' | 'user_service_account'>;

const userAuditLabel = (targetUser: UserAuditTarget) => {
  if (ENABLED_DEMO_MODE) {
    return REDACTED_USER.user_email;
  }
  return targetUser.user_service_account ? targetUser.name : targetUser.user_email;
};

const userAuditEntityName = (targetUser: Pick<UserAuditTarget, 'name'>) => (ENABLED_DEMO_MODE ? REDACTED_USER.name : targetUser.name);

const ME_USER_MODIFIABLE_ATTRIBUTES = [
  'user_email',
  'user_name',
  'description',
  'firstname',
  'lastname',
  'theme',
  'language',
  'personal_notifiers',
  'default_dashboard',
  'default_dashboard_preset',
  'default_time_field',
  'unit_system',
  'date_format',
  'time_format',
  'submenu_show_icons',
  'bootstrap_wizard_skipped',
  'submenu_auto_collapse',
  'monochrome_labels',
  'unsubscribed_news_feed_types',
  'datatable_view_preferences',
  'password',
  'draft_context',
];

const computeImpactedUsers = async (context: AuthContext, user: AuthUser, roleId: string) => {
  // Get all groups that have this role
  const groupsRoles = await fullRelationsList(context, user, RELATION_HAS_ROLE, { toId: roleId, fromTypes: [ENTITY_TYPE_GROUP] });
  const groupIds = groupsRoles.map((group) => group.fromId);
  // Get all users for groups
  const usersGroups = await fullRelationsList(context, user, RELATION_MEMBER_OF, { toId: groupIds, toTypes: [ENTITY_TYPE_GROUP] });
  const userIds = R.uniq(usersGroups.map((u) => u.fromId));
  // Mark for refresh all impacted sessions
  return internalFindByIds(context, user, userIds);
};

const roleUsersCacheRefresh = async (context: AuthContext, user: AuthUser, roleId: string) => {
  const users = await computeImpactedUsers(context, user, roleId);
  await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, users, user);
};

type OriginRequest = Pick<Express.Request, 'ip' | 'headers' | 'header'> & { sessionID?: string };
type OriginUser = Partial<AuthUser> & { headers_audit?: string[] };

export const userWithOrigin = <T extends OriginUser>(req: OriginRequest, user: T, originHeaders: Partial<UserOrigin> = {}) => {
  // /!\ This metadata information is used in different ways
  // - In audit logs to identify the user
  // - In stream message to also identifier the user
  // - In logging system to know the level of the error message

  // Additional header from "authentication with header" authentication mode
  const sso_headers_metadata = R.mergeAll((user.headers_audit ?? [])
    .map((header: string) => ({ [header]: req.header(header) })));
  const tracing_headers_metadata = getRequestAuditHeaders(req);
  const hashedSessionId = req?.sessionID ? hashSHA256(req.sessionID) : undefined;
  const origin = {
    socket: 'query',
    ip: req?.ip,
    user_id: user.id,
    group_ids: user.groups?.map((g) => g.internal_id) ?? [],
    organization_ids: user.organizations?.map((o) => o.internal_id) ?? [],
    user_metadata: { ...sso_headers_metadata, ...tracing_headers_metadata, sessionHash: hashedSessionId },
    referer: req?.headers.referer,
    applicant_id: req?.headers['opencti-applicant-id'],
    call_retry_number: req?.headers['opencti-retry-number'],
    playbook_id: req?.headers['opencti-playbook-id'],
    ...originHeaders,
  };
  return { ...user, origin };
};

export const extractTokenFromBearer = (authorization: string | undefined) => {
  const isBearer = authorization && authorization.startsWith(BEARER);
  return isBearer ? authorization.substring(BEARER.length) : null;
};

export const TOKEN_MASK = '****';
const TOKEN_MASK_VISIBLE_CHARS = 4;
// Below this length, showing the last characters would reveal too much of the token
const TOKEN_MASK_MIN_LENGTH = 12;

/**
 * The single mask of an API token, used everywhere a token is shown or written:
 * the stored masked_token (GraphQL API and UI), the admin base token, the legacy
 * token migration and the logs. Only the last 4 characters are kept, never a prefix.
 */
export const maskToken = (token: string | null | undefined): string => {
  if (!token || token.length < TOKEN_MASK_MIN_LENGTH) {
    return TOKEN_MASK;
  }
  return `${TOKEN_MASK}${token.slice(-TOKEN_MASK_VISIBLE_CHARS)}`;
};

/**
 * Log metadata of a failed token authentication: the token is masked with maskToken.
 */
export const buildTokenAuthFailureLogMeta = (
  cause: unknown,
  bearerToken: string,
  req: { headers: Record<string, string | string[] | undefined> },
) => ({
  cause,
  masked_token: maskToken(bearerToken),
  user_agent: req.headers['user-agent'] || 'unknown',
  origin: req.headers.origin || req.headers.referer || 'unknown',
});

const extractInfoFromBasicAuth = (authorization: string | undefined) => {
  const isBasic = authorization && authorization.startsWith(BASIC);
  if (isBasic) {
    const b64auth = authorization.substring(BASIC.length);
    const [username, password] = Buffer.from(b64auth, 'base64').toString().split(':');
    return { username, password };
  }
  return {};
};

const extractUserFromBasicAuth = async (authorization: string | undefined) => {
  const { username, password } = extractInfoFromBasicAuth(authorization);
  if (username && password) {
    return { username, password };
  }
  return null;
};

export const findById = async (context: AuthContext, user: AuthUser, userId: string) => {
  if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES) && user.id !== userId) {
    // if no organization in common with the logged user administrated organizations
    const memberOrganizations = await fullEntitiesThroughRelationsToList(context, user, userId, RELATION_PARTICIPATE_TO, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    const myOrganizationsIds = user.administrated_organizations.map((organization) => organization.id);
    if (!memberOrganizations.map((organization) => organization.id).find((orgaId) => myOrganizationsIds.includes(orgaId))) {
      throw ForbiddenAccess();
    }
  }
  if (INTERNAL_USERS[userId]) {
    return INTERNAL_USERS[userId];
  }
  const data = await storeLoadById<BasicStoreEntityUser>(context, user, userId, ENTITY_TYPE_USER);
  // buildCompleteUser strips them too: kept here as a second safeguard
  return buildCompleteUser(context, data ? withoutUserSecrets(data) : data);
};

export const findAllUser = async (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntityUser>) => {
  const { filters, noRegardingOfFilterIdsCheck } = buildUserOrganizationRestrictedFiltersOptions(user, args.filters);
  return fullEntitiesList(context, user, [ENTITY_TYPE_USER], { ...args, filters, noRegardingOfFilterIdsCheck });
};

export const findUserPaginated = async (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntityUser>) => {
  const { filters, noRegardingOfFilterIdsCheck } = buildUserOrganizationRestrictedFiltersOptions(user, args.filters);
  return pageEntitiesConnection<BasicStoreEntityUser>(context, user, [ENTITY_TYPE_USER], { ...args, filters, noRegardingOfFilterIdsCheck });
};

const postResolveMembersFunction = (context: AuthContext, user: AuthUser) => {
  return async (usersResult: ParticipantWithOrgIds[]) => {
    return filterMembersUsersWithUsersOrgs(context, user, usersResult, FilterMembersMode.EXCLUDE);
  };
};

export const findCreators = (context: AuthContext, user: AuthUser, args: QueryCreatorsArgs) => {
  const { entityTypes = [] } = args;
  const creatorsFilter = postResolveMembersFunction(context, user);
  return fullEntitiesThoughAggregationConnection(context, user, CREATOR_FILTER, ENTITY_TYPE_USER, { ...args, types: entityTypes, postResolveFilter: creatorsFilter });
};

export const findAssignees = (context: AuthContext, user: AuthUser, args: QueryAssigneesArgs) => {
  const { entityTypes = [] } = args;
  const assigneesFilter = postResolveMembersFunction(context, user);
  return fullEntitiesThoughAggregationConnection(context, user, ASSIGNEE_FILTER, ENTITY_TYPE_USER, { ...args, types: entityTypes, postResolveFilter: assigneesFilter });
};
export const findParticipants = (context: AuthContext, user: AuthUser, args: QueryParticipantsArgs) => {
  const { entityTypes = [] } = args;
  const participantsFilter = postResolveMembersFunction(context, user);
  return fullEntitiesThoughAggregationConnection(context, user, PARTICIPANT_FILTER, ENTITY_TYPE_USER, { ...args, types: entityTypes, postResolveFilter: participantsFilter });
};

export const findMembersPaginated = async (context: AuthContext, user: AuthUser, args: any) => {
  return findMembersPaginatedWithOrgaRestriction(context, user, args);
};

export const findAllMembers = async (context: AuthContext, user: AuthUser, args: any) => {
  return findAllMembersWithOrgaRestriction(context, user, args);
};

export const findUserWithCapabilities = async (context: AuthContext, user: AuthUser, capabilities: string[]) => {
  const users = await getEntitiesListFromCache<AuthUser>(context, user, ENTITY_TYPE_USER);
  return users.filter((u) => u.capabilities.some((userCapability) => capabilities.some((capability) => capability === userCapability.name)));
};

export const findAllSystemMemberPaginated = () => {
  const members = R.values(INTERNAL_USERS_WITHOUT_REDACTED);
  return buildPagination(0, null, members.map((r) => ({ node: r })), members.length);
};

type CreatorSourceUser = AuthUser & { description?: string; [RELATION_PARTICIPATE_TO]?: string[] };
// build only a creator object with what we need to expose of users
const buildCreatorUser = (user: CreatorSourceUser | undefined) => {
  if (!user) {
    return user;
  }
  return {
    id: user.id,
    entity_type: user.entity_type,
    name: ENABLED_DEMO_MODE ? REDACTED_USER.name : user.name,
    description: user.description,
    standard_id: user.id,
    [RELATION_PARTICIPATE_TO]: user[RELATION_PARTICIPATE_TO],
    // Service accounts stay visible whatever their organization, see filterMembersUsersWithUsersOrgs
    user_service_account: user.user_service_account,
  };
};
export const batchCreator = async (context: AuthContext, user: AuthUser, userIds: string[]) => {
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  return userIds.map((id) => INTERNAL_USERS[id] || buildCreatorUser(platformUsers.get(id)) || SYSTEM_USER);
};

export const batchCreators = async (context: AuthContext, user: AuthUser, userListIds: (string | string[])[]) => {
  const userIds = userListIds.map((u) => (Array.isArray(u) ? u : [u]));
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  return userIds.map((ids) => ids.map((id) => INTERNAL_USERS[id] || buildCreatorUser(platformUsers.get(id)) || SYSTEM_USER));
};

export const userOrganizationsPaginatedWithoutInferences = async (context: AuthContext, user: AuthUser, userId: string, opts: EntityOptions<BasicStoreEntityOrganization>) => {
  const args = { ...opts, withInferences: false };
  return pageRegardingEntitiesConnection<BasicStoreEntityOrganization>(context, user, userId, RELATION_PARTICIPATE_TO, ENTITY_TYPE_IDENTITY_ORGANIZATION, false, args);
};

export const userOrganizationsPaginated = async (context: AuthContext, user: AuthUser, userId: string, opts: EntityOptions<BasicStoreEntityOrganization>) => {
  return pageRegardingEntitiesConnection<BasicStoreEntityOrganization>(context, user, userId, RELATION_PARTICIPATE_TO, ENTITY_TYPE_IDENTITY_ORGANIZATION, false, opts);
};

type UserWithStoreRoles = Omit<AuthUser, 'roles'> & { roles: BasicStoreEntity[] };
type RoleSortKey = (role: BasicStoreEntity) => R.Ord;
export const userRoles = async (context: AuthContext, _user: AuthUser, userId: string, opts: UserRolesArgs) => {
  const { orderBy, orderMode } = opts;
  const platformUsers = await getEntitiesMapFromCache<UserWithStoreRoles>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const userLoaded = platformUsers.get(userId);
  let roles: BasicStoreEntity[];
  if (userLoaded) {
    roles = userLoaded.roles ?? [];
  } else {
    // The users cache can miss the user while it is rebuilt (after a group membership change):
    // resolve the roles from the database instead of failing the whole query
    const [userRolesFromDb] = await batchRolesForUsers(context, SYSTEM_USER, [userId]);
    roles = userRolesFromDb ?? [];
  }
  if (orderBy) {
    if (orderMode === 'desc') {
      return R.sortWith<BasicStoreEntity>([R.descend(R.prop(orderBy) as RoleSortKey)])(roles);
    }
    return R.sortWith<BasicStoreEntity>([R.ascend(R.prop(orderBy) as RoleSortKey)])(roles);
  }
  return roles;
};

export const userGroupsPaginated = async (context: AuthContext, user: AuthUser, userId: string, opts: EntityOptions<BasicGroupEntity>) => {
  return pageRegardingEntitiesConnection(context, user, userId, RELATION_MEMBER_OF, ENTITY_TYPE_GROUP, false, opts);
};

export const groupRolesPaginated = async (context: AuthContext, user: AuthUser, groupId: string, opts: EntityOptions<BasicStoreEntity>) => {
  return pageRegardingEntitiesConnection(context, user, groupId, RELATION_HAS_ROLE, ENTITY_TYPE_ROLE, false, opts);
};

export const batchUserTokens = async (__: AuthContext, _: AuthUser, batchUsers: Pick<AuthUser, 'api_tokens'>[]) => {
  const tokenIds = batchUsers.flatMap((u) => u.api_tokens ?? []).map((token) => token.id);
  const tokensMap = await getTokensUsage(tokenIds);
  return batchUsers.map((u) => (u.api_tokens ?? []).map((token) => ({ ...token, last_used_at: tokensMap[token.id] })));
};

export const batchRolesForUsers = async (context: AuthContext, user: AuthUser, userIds: string[], opts: EntityOptions<BasicStoreEntity> = {}) => {
  // Get all groups for users
  const usersGroups = await fullRelationsList(context, user, RELATION_MEMBER_OF, { fromId: userIds, toTypes: [ENTITY_TYPE_GROUP] });
  const groupIds: string[] = [];
  const usersWithGroups: Record<string, string[]> = {};
  usersGroups.forEach((userGroup) => {
    if (!groupIds.includes(userGroup.toId)) {
      groupIds.push(userGroup.toId);
    }
    if (usersWithGroups[userGroup.fromId]) {
      usersWithGroups[userGroup.fromId] = [...usersWithGroups[userGroup.fromId], userGroup.toId];
    } else {
      usersWithGroups[userGroup.fromId] = [userGroup.toId];
    }
  });
  // Get all roles for groups
  const roleIds: string[] = [];
  const groupWithRoles: Record<string, string[]> = {};
  const groupsRoles = await fullRelationsList(context, user, RELATION_HAS_ROLE, { fromId: groupIds, toTypes: [ENTITY_TYPE_ROLE] });
  groupsRoles.forEach((groupRole) => {
    if (!roleIds.includes(groupRole.toId)) {
      roleIds.push(groupRole.toId);
    }
    if (groupWithRoles[groupRole.fromId]) {
      groupWithRoles[groupRole.fromId] = [...groupWithRoles[groupRole.fromId], groupRole.toId];
    } else {
      groupWithRoles[groupRole.fromId] = [groupRole.toId];
    }
  });
  const roles = await fullEntitiesList(context, user, [ENTITY_TYPE_ROLE], { ...opts, ids: roleIds });
  return userIds.map((u) => {
    const groups = usersWithGroups[u] ?? [];
    const idRoles = uniq(groups.map((g) => groupWithRoles[g] ?? []).flat());
    return roles.filter((t) => idRoles.includes(t.internal_id));
  });
};

export const batchRolesForGroups = async (context: AuthContext, user: AuthUser, groupIds: string[], opts: EntityOptions<BasicStoreEntity> = {}) => {
  if (groupIds.length === 0) {
    return [];
  }
  const groupsRoles = await fullRelationsList(context, user, RELATION_HAS_ROLE, { fromId: groupIds, toTypes: [ENTITY_TYPE_ROLE] });
  const roleIds = uniq(groupsRoles.map(({ toId }) => toId));
  const roles = roleIds.length > 0 ? await fullEntitiesList(context, user, [ENTITY_TYPE_ROLE], { ...opts, ids: roleIds }) : [];
  return groupIds.map((groupId) => {
    const idRoles = groupsRoles.filter(({ fromId }) => fromId === groupId).map(({ toId }) => toId);
    return roles.filter((role) => idRoles.includes(role.internal_id));
  });
};

export const computeAvailableMarkings = <T extends BasicStoreEntityMarkingDefinition>(userMarkings: BasicStoreEntityMarkingDefinition[], allMarkings: T[]) => {
  const computedMarkings = [];
  for (let index = 0; index < userMarkings.length; index += 1) {
    const userMarking = userMarkings[index];
    // Find all marking of same type with rank <=
    const findMarking = R.find((m) => m.id === userMarking.id, allMarkings);
    if (isNotEmptyField(findMarking)) {
      // Add the marking in the list
      computedMarkings.push(findMarking);
      // Compute accessible lower markings
      const { x_opencti_order: order, definition_type: type } = findMarking;
      const lowerMatchingMarkings = R.filter((m) => {
        return userMarking.id !== m.id && m.definition_type === type && m.x_opencti_order <= order;
      }, allMarkings);
      pushAll(computedMarkings, lowerMatchingMarkings);
    } else {
      const error = { marking: userMarking, available_markings: allMarkings };
      throw UnsupportedError('[ACCESS] USER MARKING INACCESSIBLE', { error });
    }
  }
  return R.uniqBy((m) => m.id, computedMarkings);
};

// Return all the available markings a user can share
export const getAvailableDataSharingMarkings = async (context: AuthContext, user: AuthUser) => {
  const maxMarkings = user.max_shareable_marking;
  const allMarkings = await getEntitiesListFromCache<BasicStoreEntityMarkingDefinition>(context, SYSTEM_USER, ENTITY_TYPE_MARKING_DEFINITION);
  return computeAvailableMarkings(maxMarkings, allMarkings);
};

export const checkUserCanShareMarkings = async (context: AuthContext, user: AuthUser, markingsToShare: StoreMarkingDefinition[]) => {
  const shareableMarkings = await getAvailableDataSharingMarkings(context, user);
  const contentMaxMarkingsIsShareable = markingsToShare.every((m) => (
    shareableMarkings.some((shareableMarking) => m.definition_type === shareableMarking.definition_type && m.x_opencti_order <= shareableMarking.x_opencti_order)));
  if (!contentMaxMarkingsIsShareable) {
    throw ForbiddenAccess('You are not allowed to share these markings', { markings: markingsToShare.map((m) => m.id) });
  }
};

type MaxShareableMarking = { type: string; value: string };
type GroupWithShareableMarkings = { max_shareable_markings?: MaxShareableMarking[] };
const getUserAndGlobalMarkings = async (
  context: AuthContext,
  userId: string,
  userGroups: GroupWithShareableMarkings[],
  userMarkings: BasicStoreEntityMarkingDefinition[],
  capabilities: UserCapability[],
) => {
  const userCapabilities = capabilities.map((c) => c.name);
  const shouldBypass = userCapabilities.includes(BYPASS) || userId === OPENCTI_ADMIN_UUID;
  const allMarkingsPromise = getEntitiesListFromCache<BasicStoreEntityMarkingDefinition>(context, SYSTEM_USER, ENTITY_TYPE_MARKING_DEFINITION);
  const defaultGroupMarkingsPromise = defaultMarkingDefinitionsFromGroups(context, userGroups);
  let computeUserMarkings: BasicStoreEntityMarkingDefinition[];
  let maxShareableMarkings: BasicStoreEntityMarkingDefinition[] | string[];
  const [all, defaultMarkings] = await Promise.all([allMarkingsPromise, defaultGroupMarkingsPromise]);
  if (shouldBypass) { // Bypass user have all platform markings and can share all markings
    computeUserMarkings = all;
    maxShareableMarkings = all;
  } else { // Standard user have markings related to his groups
    computeUserMarkings = userMarkings;
    const notShareableMarkings = userGroups.flatMap(({ max_shareable_markings }) => max_shareable_markings?.filter(({ value }) => value === 'none').map(({ type }) => type));
    const groupsMaxShareableMarkings = userGroups.flatMap(({ max_shareable_markings }) => max_shareable_markings?.filter(({ value }) => value !== 'none')).filter((m) => !!m);
    const allShareableMarkings = all.filter(({ definition_type }) => (
      !notShareableMarkings.includes(definition_type) && !groupsMaxShareableMarkings.some(({ type }) => type === definition_type)
    )).filter(({ id }) => computeUserMarkings.some((m) => m.id === id)).map(({ id }) => id);
    maxShareableMarkings = [...groupsMaxShareableMarkings.map(({ value }) => value), ...allShareableMarkings];
  }
  const computedMarkings = computeAvailableMarkings(computeUserMarkings, all);
  return { user: computedMarkings, default: defaultMarkings, max_shareable: await cleanMarkings(context, maxShareableMarkings) };
};

export const roleCapabilities = async (context: AuthContext, user: AuthUser, roleId: string, relationshipType: string = RELATION_HAS_CAPABILITY) => {
  return await fullEntitiesThroughRelationsToList<BasicCapabilityEntity>(context, user, roleId, relationshipType, ENTITY_TYPE_CAPABILITY);
};

export const getDefaultHiddenTypes = (entities: { default_hidden_types?: string[] }[]) => {
  let userDefaultHiddenTypes = entities.map((entity) => entity.default_hidden_types).flat();
  userDefaultHiddenTypes = uniq(userDefaultHiddenTypes.filter((type) => type !== undefined));
  return userDefaultHiddenTypes;
};

export const findRoleById = (context: AuthContext, user: AuthUser, roleId: string) => {
  return storeLoadById<BasicStoreEntity>(context, user, roleId, ENTITY_TYPE_ROLE);
};

export const findRoles = (context: AuthContext, user: AuthUser, args: QueryRolesArgs | EntityOptions<BasicStoreEntity>) => {
  return pageEntitiesConnection(context, user, [ENTITY_TYPE_ROLE], args);
};

export const findAllRoles = (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntity> = {}) => {
  return fullEntitiesList(context, user, [ENTITY_TYPE_ROLE], args);
};

export const findCapabilities = async (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntity>, relationship_type: string = RELATION_HAS_CAPABILITY) => {
  const filters = relationship_type === RELATION_HAS_CAPABILITY_IN_DRAFT
    ? addFilter(args.filters, 'name', CAPABILITIES_IN_DRAFT_NAMES)
    : args.filters;
  return await pageEntitiesConnection(context, user, [ENTITY_TYPE_CAPABILITY], {
    ...args,
    filters,
    orderBy: 'attribute_order',
  });
};

export const findRolesWithCapabilityInDraft = async (context: AuthContext, user: AuthUser, args?: RelationOptions<BasicStoreRelation>) => {
  return R.uniqBy((relation) => relation.fromId,
    await fullRelationsList(
      context,
      user,
      RELATION_HAS_CAPABILITY_IN_DRAFT, {
        ...args,
        fromTypes: [ENTITY_TYPE_ROLE],
        toTypes: [ENTITY_TYPE_CAPABILITY],
      }),
  );
};

export const roleDelete = async (context: AuthContext, user: AuthUser, roleId: string) => {
  const deleted = await deleteElementById<StoreEntity>(context, user, roleId, ENTITY_TYPE_ROLE);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes role \`${deleted.name}\``,
    context_data: { id: roleId, entity_type: ENTITY_TYPE_ROLE, input: deleted },
  });
  await roleUsersCacheRefresh(context, user, roleId);
  return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].DELETE_TOPIC, deleted, user).then(() => roleId);
};

export const roleCleanContext = async (context: AuthContext, user: AuthUser, roleId: string) => {
  await delEditContext(user, roleId);
  return storeLoadById(context, user, roleId, ENTITY_TYPE_ROLE).then((role) => {
    return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].EDIT_TOPIC, role, user);
  });
};

export const roleEditContext = async (context: AuthContext, user: AuthUser, roleId: string, input: EditContext) => {
  await setEditContext(user, roleId, input);
  return storeLoadById(context, user, roleId, ENTITY_TYPE_ROLE).then((role) => {
    return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].EDIT_TOPIC, role, user);
  });
};

const isUserAdministratingOrga = (user: AuthUser, organizationId: string) => {
  return user.administrated_organizations.some(({ id }) => id === organizationId);
};

type UserWithOrganizationIds = BasicStoreEntityUser & { [RELATION_PARTICIPATE_TO]?: string[] };
const loadUserToUpdateWithAccessCheck = async (context: AuthContext, user: AuthUser, userId: string) => {
  const userToUpdate = await internalLoadById<UserWithOrganizationIds>(context, user, userId, { type: ENTITY_TYPE_USER });
  if (!userToUpdate) {
    throw FunctionalError(`${ENTITY_TYPE_USER} cannot be found.`, { userId });
  }
  if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES) && user.id !== userId) {
    // Check in an organization admin edits a user that's not in its administrated organizations
    if (isOnlyOrgaAdmin(user)) {
      const myAdministratedOrganizationsIds = user.administrated_organizations.map((orga) => orga.id);
      if (!userToUpdate[RELATION_PARTICIPATE_TO]?.find((orga: string) => myAdministratedOrganizationsIds.includes(orga))) {
        throw ForbiddenAccess();
      }
    } else {
      throw ForbiddenAccess();
    }
  }
  return userToUpdate;
};

export const assignOrganizationToUser = async (context: AuthContext, user: AuthUser, userId: string, organizationId: string) => {
  if (isOnlyOrgaAdmin(user)) {
    // When user is organization admin, we make sure she is also admin of organization added
    if (!isUserAdministratingOrga(user, organizationId)) {
      throw ForbiddenAccess();
    }
  }
  // check the user is accessible
  const targetUser = await loadUserToUpdateWithAccessCheck(context, user, userId);

  const input = { fromId: userId, toId: organizationId, relationship_type: RELATION_PARTICIPATE_TO };
  const created = await createRelation(context, user, input);
  const actionUserName = userAuditLabel(targetUser);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `adds ${created.toType} \`${extractEntityRepresentativeName(created.to)}\` to user \`${actionUserName}\``,
    context_data: { id: targetUser.id, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(targetUser), input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user);
};

export const assignOrganizationNameToUser = async (context: AuthContext, user: AuthUser, userId: string, organizationName: string) => {
  const organization = { name: organizationName, identity_class: 'organization' };
  const generateToId = generateStandardId(ENTITY_TYPE_IDENTITY_ORGANIZATION, organization);
  return assignOrganizationToUser(context, user, userId, generateToId);
};

export const assignGroupToUser = async (context: AuthContext, user: AuthUser, userId: string, groupName: string) => {
  const targetUser = await findById(context, user, userId);
  if (!targetUser) {
    throw FunctionalError('Cannot add the relation, User cannot be found.', { userId });
  }
  // No need for audit log here, only use for provider login
  const generateToId = generateStandardId(ENTITY_TYPE_GROUP, { name: groupName });
  const assignInput = {
    fromId: userId,
    toId: generateToId,
    relationship_type: RELATION_MEMBER_OF,
  };
  const rel = await createRelation(context, user, assignInput);
  await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user);
  return rel;
};

type PasswordInlinePolicy = Pick<BasicStoreSettings, 'password_policy_min_length' | 'password_policy_max_length' | 'password_policy_min_symbols' | 'password_policy_min_numbers' | 'password_policy_min_words' | 'password_policy_min_lowercase' | 'password_policy_min_uppercase'>;
export const checkPasswordInlinePolicy = (context: AuthContext, policy: PasswordInlinePolicy, password: string) => {
  const {
    password_policy_min_length,
    password_policy_max_length,
    password_policy_min_symbols,
    password_policy_min_numbers,
    password_policy_min_words,
    password_policy_min_lowercase,
    password_policy_min_uppercase,
  } = policy;
  const errors = [];
  if (isEmptyField(password)) {
    errors.push('required');
  }
  if (password_policy_min_length && password_policy_min_length > 0) {
    if (password.length < password_policy_min_length) {
      errors.push(`size must be >= ${password_policy_min_length}`);
    }
  }
  if (password_policy_max_length && password_policy_max_length > 0) {
    if (password.length > password_policy_max_length) {
      errors.push(`size must be <= ${password_policy_max_length}`);
    }
  }
  if (password_policy_min_symbols && password_policy_min_symbols > 0) {
    if ((password.match(/[^a-zA-Z0-9]/g) ?? []).length < password_policy_min_symbols) {
      errors.push(`number of symbols must be >= ${password_policy_min_symbols}`);
    }
  }
  if (password_policy_min_numbers && password_policy_min_numbers > 0) {
    if ((password.match(/[0-9]/g) ?? []).length < password_policy_min_numbers) {
      errors.push(`number of digits must be >= ${password_policy_min_numbers}`);
    }
  }
  if (password_policy_min_words && password_policy_min_words > 0) {
    if (password.split(/[|, _-]/).length < password_policy_min_words) {
      errors.push(`number of words must be >= ${password_policy_min_words}`);
    }
  }
  if (password_policy_min_lowercase && password_policy_min_lowercase > 0) {
    if ((password.match(/[a-z]/g) ?? []).length < password_policy_min_lowercase) {
      errors.push(`number of lower chars must be >= ${password_policy_min_lowercase}`);
    }
  }
  if (password_policy_min_uppercase && password_policy_min_uppercase > 0) {
    if ((password.match(/[A-Z]/g) ?? []).length < password_policy_min_uppercase) {
      errors.push(`number of upper chars must be >= ${password_policy_min_uppercase}`);
    }
  }
  return errors;
};

const PASSWORD_UPPERCASE_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const PASSWORD_LOWERCASE_CHARS = 'abcdefghijklmnopqrstuvwxyz';
const PASSWORD_NUMBER_CHARS = '0123456789';
const PASSWORD_SYMBOL_CHARS = '!@#$%^&*()+=.?';
const PASSWORD_WORD_SEPARATOR = '-';
const GENERATED_PASSWORD_DEFAULT_LENGTH = 32;

const randomCharsFrom = (chars: string, count: number) => {
  return Array.from({ length: count }, () => chars[crypto.randomInt(chars.length)]);
};

// Fisher-Yates shuffle
const shuffleInPlace = <T>(elements: T[]) => {
  for (let i = elements.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(i + 1);
    [elements[i], elements[j]] = [elements[j], elements[i]];
  }
  return elements;
};

const positive = (value: number | null | undefined) => Math.max(value ?? 0, 0);

// Generate a random password that satisfies the given password policy
const passwordPolicyRequirements = (policy: PasswordInlinePolicy) => {
  const minUppercase = positive(policy.password_policy_min_uppercase);
  const minLowercase = positive(policy.password_policy_min_lowercase);
  const minNumbers = positive(policy.password_policy_min_numbers);
  const wordsCount = Math.max(positive(policy.password_policy_min_words), 1);
  const separatorsCount = wordsCount - 1;
  // Word separators are also symbols, use them to satisfy both constraints
  const extraSymbolsCount = Math.max(positive(policy.password_policy_min_symbols) - separatorsCount, 0);
  const requiredCharsCount = minUppercase + minLowercase + minNumbers + extraSymbolsCount;
  // Each word must contain at least one random char
  const minBodyLength = Math.max(requiredCharsCount, wordsCount);
  const minLength = Math.max(positive(policy.password_policy_min_length), minBodyLength + separatorsCount);
  const maxLength = positive(policy.password_policy_max_length);
  return { minUppercase, minLowercase, minNumbers, separatorsCount, extraSymbolsCount, requiredCharsCount, minLength, maxLength };
};

// Whether checkPasswordInlinePolicy accepts a password of at most the maximum length: a word separator is also a symbol,
// and the words it splits may be empty
export const isPasswordPolicySatisfiable = (policy: PasswordInlinePolicy) => {
  const maxLength = positive(policy.password_policy_max_length);
  const symbolsCount = Math.max(positive(policy.password_policy_min_symbols), positive(policy.password_policy_min_words) - 1);
  const charsCount = positive(policy.password_policy_min_uppercase) + positive(policy.password_policy_min_lowercase)
    + positive(policy.password_policy_min_numbers) + symbolsCount;
  return maxLength === 0 || maxLength >= Math.max(positive(policy.password_policy_min_length), charsCount);
};

export const generatePasswordFromPolicy = (policy: PasswordInlinePolicy) => {
  const { minUppercase, minLowercase, minNumbers, separatorsCount, extraSymbolsCount, requiredCharsCount, minLength, maxLength } = passwordPolicyRequirements(policy);
  // Check policy feasibility before allocating anything: the generated words are never empty
  if (maxLength > 0 && maxLength < minLength) {
    throw FunctionalError('Unable to generate a password: password policy cannot be satisfied', { minLength, maxLength });
  }
  let length = Math.max(minLength, GENERATED_PASSWORD_DEFAULT_LENGTH);
  if (maxLength > 0) {
    length = Math.min(length, maxLength);
  }
  const bodyLength = length - separatorsCount;
  const bodyChars = shuffleInPlace([
    ...randomCharsFrom(PASSWORD_UPPERCASE_CHARS, minUppercase),
    ...randomCharsFrom(PASSWORD_LOWERCASE_CHARS, minLowercase),
    ...randomCharsFrom(PASSWORD_NUMBER_CHARS, minNumbers),
    ...randomCharsFrom(PASSWORD_SYMBOL_CHARS, extraSymbolsCount),
    ...randomCharsFrom(PASSWORD_UPPERCASE_CHARS + PASSWORD_LOWERCASE_CHARS + PASSWORD_NUMBER_CHARS, bodyLength - requiredCharsCount),
  ]);
  // Split the body into non-empty words, by inserting separators at distinct random positions
  const bodyPositions = Array.from({ length: bodyLength - 1 }, (_, index) => index + 1);
  const separatorPositions = new Set(shuffleInPlace(bodyPositions).slice(0, separatorsCount));
  return bodyChars.map((char, index) => (separatorPositions.has(index) ? `${PASSWORD_WORD_SEPARATOR}${char}` : char)).join('');
};

export const generatePasswordMatchingPolicy = async (context: AuthContext) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const password = generatePasswordFromPolicy(settings);
  const errors = checkPasswordInlinePolicy(context, settings, password);
  if (errors.length > 0) {
    throw FunctionalError(`Unable to generate a password matching the password policy: ${errors.join(', ')}`);
  }
  return password;
};

// Check the configured admin password against the local password policy, without ever logging the password:
// a warning while app:admin:secure_by_default is false, a startup failure once it is true
export const checkAdminPasswordPolicy = (context: AuthContext, policy: PasswordInlinePolicy, password: string) => {
  const failedRules = checkPasswordInlinePolicy(context, policy, password);
  if (failedRules.length === 0) {
    return;
  }
  if (isAdminSecureByDefault()) {
    throw ConfigurationError('The admin password (app:admin:password) does not match the local password policy', { failed_rules: failedRules });
  }
  logApp.warn('[OPENCTI] The admin password (app:admin:password) does not match the local password policy (app:admin:secure_by_default=false). '
    + 'The platform will refuse to start in an upcoming version: change the admin password, then set APP__ADMIN__SECURE_BY_DEFAULT=true to opt in now.', { failed_rules: failedRules });
};

export const ADMIN_PASSWORD_POLICY_MISMATCH_REASON = 'The configured admin password (app:admin:password) does not match this password policy, '
  + 'and app:admin:secure_by_default is enabled: the platform would refuse to start. Change the admin password first';

// The rules of a new local password policy that the configured admin password fails, once app:admin:secure_by_default is enabled:
// such a policy would make the platform refuse to start on the next restart. Empty when the switch is off or the admin is externally managed
export const adminPasswordPolicyFailedRules = (context: AuthContext, policy: PasswordInlinePolicy) => {
  if (!isAdminSecureByDefault() || isAdminExternallyManaged()) {
    return [];
  }
  return checkPasswordInlinePolicy(context, policy, String(getConfigurationAdminPassword() ?? ''));
};

// Refuse a new local password policy that the configured admin password does not match, once app:admin:secure_by_default is enabled
export const checkPolicyAcceptsAdminPassword = (context: AuthContext, policy: PasswordInlinePolicy) => {
  const failedRules = adminPasswordPolicyFailedRules(context, policy);
  if (failedRules.length > 0) {
    throw FunctionalError(ADMIN_PASSWORD_POLICY_MISMATCH_REASON, { failed_rules: failedRules });
  }
};

export const checkPasswordFromPolicy = async (context: AuthContext, password: string) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const errors = checkPasswordInlinePolicy(context, settings, password);
  if (errors.length > 0) {
    throw FunctionalError(`Invalid password: ${errors.join(', ')}`);
  }
};

export const computePasswordValidUntilFromPolicy = async (context: AuthContext) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const validityDays = Number(settings.password_policy_validity_days ?? 0);
  if (!Number.isFinite(validityDays) || validityDays <= 0) {
    return null;
  }
  return DateTime.utc().plus({ days: validityDays }).toString();
};

/**
 * Clears `password_valid_until` on all internal users.
 * Called when the admin disables the password validity policy (sets validity days to 0).
 */
export const clearAllUsersPasswordValidUntil = async (_context: AuthContext) => {
  await elRawUpdateByQuery({
    index: [READ_INDEX_INTERNAL_OBJECTS],
    refresh: true,
    conflicts: 'proceed',
    body: {
      script: { source: 'ctx._source.password_valid_until = null;' },
      query: {
        bool: {
          must: [
            { term: { 'entity_type.keyword': ENTITY_TYPE_USER } },
          ],
          must_not: [
            { term: { external: true } },
          ],
          filter: [
            { exists: { field: 'password_valid_until' } },
          ],
        },
      },
    },
  });
  await publishCacheResetEvent(ENTITY_TYPE_USER);
};

/**
 * Adjusts `password_valid_until` on all internal users when the validity policy duration changes.
 * When coming from a disabled state (oldDays <= 0), all users get now + newDays.
 * When shifting between active policies, shifts existing dates by the difference.
 * Example: old=600 days, new=30 days → diff=-570 days → all dates shifted back by 570 days.
 *
 * @param {number} oldDays - Previous validity duration in days
 * @param {number} newDays - New validity duration in days
 */
export const adjustAllUsersPasswordValidUntil = async (_context: AuthContext, oldDays: number, newDays: number) => {
  const diffDays = newDays - oldDays;
  if (diffDays === 0) return;

  if (oldDays <= 0) {
    // Coming from disabled state: set fresh now + newDays for all internal users
    const newExpiry = DateTime.utc().plus({ days: newDays }).toString();
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      conflicts: 'proceed',
      body: {
        script: {
          source: 'ctx._source.password_valid_until = params.expiry;',
          params: { expiry: newExpiry },
        },
        query: {
          bool: {
            must: [
              { term: { 'entity_type.keyword': ENTITY_TYPE_USER } },
            ],
            must_not: [
              { term: { external: true } },
            ],
          },
        },
      },
    });
  } else {
    // Active policy shift: move existing expiry by the diff (in milliseconds)
    const diffMs = diffDays * 24 * 60 * 60 * 1000;
    const newExpiry = DateTime.utc().plus({ days: newDays }).toString();
    // Shift existing dates
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      conflicts: 'proceed',
      body: {
        script: {
          source: `
            if (ctx._source.password_valid_until != null) {
              try {
                def current = ZonedDateTime.parse(ctx._source.password_valid_until);
                def newDate = current.plusNanos(params.diffMs * 1000000L);
                ctx._source.password_valid_until = newDate.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
              } catch (Exception e) {
                // Skip documents with unparseable dates rather than failing the whole batch
              }
            }
          `,
          params: { diffMs },
        },
        query: {
          bool: {
            must: [
              { term: { 'entity_type.keyword': ENTITY_TYPE_USER } },
            ],
            must_not: [
              { term: { external: true } },
            ],
            filter: [
              { exists: { field: 'password_valid_until' } },
            ],
          },
        },
      },
    });
    // Set fresh expiry for users who don't have one yet
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      conflicts: 'proceed',
      body: {
        script: {
          source: 'ctx._source.password_valid_until = params.expiry;',
          params: { expiry: newExpiry },
        },
        query: {
          bool: {
            must: [
              { term: { 'entity_type.keyword': ENTITY_TYPE_USER } },
            ],
            must_not: [
              { term: { external: true } },
              { exists: { field: 'password_valid_until' } },
            ],
          },
        },
      },
    });
  }
  await publishCacheResetEvent(ENTITY_TYPE_USER);
};

// A change of the password validity of the platform, for every local user: a disabled policy clears the expiration dates, another duration moves them
export const propagatePasswordValidityChange = async (context: AuthContext, oldDays: number, newDays: number) => {
  if (newDays <= 0) {
    await clearAllUsersPasswordValidUntil(context);
  } else if (newDays !== oldDays) {
    await adjustAllUsersPasswordValidUntil(context, oldDays, newDays);
  }
};

type MailTargetUser = Omit<AuthUser, 'organizations' | 'account_lock_after_date'> & {
  organizations: Array<Pick<BasicStoreEntityOrganization, 'name'>>;
  account_lock_after_date: string | undefined;
};

// lockedUserData: the values of the $locked_user and $lock variables. Only the "Send test email" button of a template
// passes them, with an example lock, so that the administrator sees what the email of a lock looks like
export const sendEmailToUser = async (context: AuthContext, user: AuthUser, input: SendUserMailInput, lockedUserData?: LockedUserEmailData) => {
  await checkEnterpriseEdition(context);
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);

  const users = await getEntitiesListFromCache<MailTargetUser>(context, user, ENTITY_TYPE_USER);
  const targetUser = users.find((usr) => input.target_user_id === usr.id || input.target_user_id === usr.standard_id);

  if (!targetUser) {
    throw UnsupportedError('Target user not found', { id: input.target_user_id });
  }

  const emailTemplate = await internalLoadById<BasicStoreEntityEmailTemplate>(context, user, input.email_template_id);
  if (!emailTemplate || emailTemplate.entity_type !== ENTITY_TYPE_EMAIL_TEMPLATE) {
    throw UnsupportedError('Invalid email template', { id: input.email_template_id });
  }

  // If the template asks for a user token, we need to generate a new one.
  let apiToken: string | undefined;
  if (emailTemplate.template_body.includes('$user.api_token')) {
    const inputToken: TokenAddInput = { name: 'Template generated token' };
    const token = await addUserTokenByAdmin(context, user, input.target_user_id, inputToken);
    apiToken = token.plaintext_token;
  }

  await sendEmailTemplateToRecipient(emailTemplate, targetUser, { platformUrl: settings.platform_url, category: 'user-notification', apiToken, lockedUserData });
  await addUserEmailSendCount();
  await publishUserAction({
    user,
    event_type: 'command',
    event_scope: 'send',
    event_access: 'administration',
    context_data: {
      id: targetUser.id,
      entity_type: ENTITY_TYPE_USER,
      entity_name: userAuditEntityName(targetUser),
      input: {
        ...input,
        to: targetUser.user_email,
      },
    },
  });
  return true;
};

type AddUserInput = UserAddInput & { external?: boolean; internal_id?: string; api_token?: string };
// skipPasswordPolicy: only for the admin initialization, which checks the password policy itself following app:admin:secure_by_default
type CreateUserOptions = { skipPasswordPolicy?: boolean };

// Not exported: addUser is the entry point, without the options
const createUser = async (context: AuthContext, user: AuthUser, newUser: AddUserInput, opts: CreateUserOptions = {}) => {
  const userServiceAccount = newUser.user_service_account;
  if (!newUser.user_email && !userServiceAccount) {
    throw FunctionalError('User cannot be created without email');
  }
  const userEmail = newUser.user_email ? normalizeEmail(newUser.user_email) : `automatic+${uuid()}@opencti.invalid`;
  if (isEmptyField(userEmail)) {
    throw FunctionalError('The email you have provided is not valid');
  }
  if (newUser.user_email) {
    const existingUser = await elLoadBy(context, SYSTEM_USER, 'user_email', userEmail, ENTITY_TYPE_USER);
    if (existingUser) {
      throw FunctionalError('User already exists', { user_id: existingUser.internal_id });
    }
  }

  if (isUserHasCapability(user, VIRTUAL_ORGANIZATION_ADMIN) && !isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    // user is Organization Admin
    // Check service account
    if (userServiceAccount) {
      throw ForbiddenAccess();
    }
    // Check organization
    const myOrganizationIds = user.administrated_organizations.map((organization) => organization.id);
    if (newUser.objectOrganization!.length === 0 || !newUser.objectOrganization!.every((orga: string) => myOrganizationIds.includes(orga))) {
      throw ForbiddenAccess();
    }
    const myGroupIds = R.uniq(user.administrated_organizations.map((orga) => orga.grantable_groups).flat());
    if (!newUser.groups!.every((group: string) => myGroupIds.includes(group))) {
      throw ForbiddenAccess();
    }
  }
  // Create the user
  let userPassword = newUser.password;
  // If user is external and password is not specified, associate a random password
  if ((newUser.external === true && isEmptyField(userPassword)) || userServiceAccount) {
    userPassword = uuid();
  } else if (!opts.skipPasswordPolicy) { // If local user, check the password policy
    await checkPasswordFromPolicy(context, userPassword!);
  }
  const passwordValidUntil = await computePasswordValidUntilFromPolicy(context);
  let userToCreate = R.pipe(
    R.assoc('user_email', userEmail),
    R.assoc('password', bcrypt.hashSync(userPassword!)),
    R.assoc('theme', newUser.theme ? newUser.theme : 'default'),
    R.assoc('language', newUser.language ? newUser.language : 'auto'),
    R.assoc('external', newUser.external ? newUser.external : false),
    R.assoc('account_status', newUser.account_status ? newUser.account_status : DEFAULT_ACCOUNT_STATUS),
    R.assoc('account_lock_after_date', newUser.account_lock_after_date),
    R.assoc('password_valid_until', userServiceAccount ? null : passwordValidUntil),
    R.assoc('unit_system', newUser.unit_system),
    R.assoc('user_confidence_level', newUser.user_confidence_level ?? null), // can be null
    R.assoc('personal_notifiers', [STATIC_NOTIFIER_UI, STATIC_NOTIFIER_EMAIL]),
    R.dissoc('roles'),
    R.dissoc('groups'),
    R.dissoc('prevent_default_groups'),
    R.dissoc('email_template_id'),
    R.dissoc('api_token'), // [SECURITY] api_token is deprecated - never persist it
  )(newUser);

  userToCreate = {
    ...userToCreate,
    user_service_account: newUser.user_service_account || false,
  };

  if (userServiceAccount) {
    userToCreate = {
      ...userToCreate,
      password: undefined,
    };
  }

  const { element, isCreation } = await createEntity(context, user, userToCreate, ENTITY_TYPE_USER, { complete: true });
  // Link to organizations
  const userOrganizations = newUser.objectOrganization ?? [];
  const relationOrganizations = userOrganizations.map((organizationId: string) => ({
    fromId: element.id,
    toId: organizationId,
    relationship_type: RELATION_PARTICIPATE_TO,
  }));
  await Promise.all(relationOrganizations.map((relation) => createRelation(context, user, relation)));
  // Add the provided groups
  let relationGroups: { fromId: string; toId: string; relationship_type: string }[] = [];
  if ((newUser.groups ?? []).length > 0) {
    relationGroups = (newUser.groups ?? []).map((group: string) => ({
      fromId: element.id,
      toId: group,
      relationship_type: RELATION_MEMBER_OF,
    }));
  }
  // if prevent_default_groups is not true, assign the default groups to the user
  if (newUser.prevent_default_groups !== true) {
    const defaultGroups = await findGroups(context, user, { filters: booleanTrueFilter('default_assignation') });
    const relationDefaultGroups = defaultGroups.edges
      .filter((e) => !(newUser.groups ?? []).includes(e.node.internal_id)) // remove groups already in new user group input
      .map((e) => ({
        fromId: element.id,
        toId: e.node.internal_id,
        relationship_type: RELATION_MEMBER_OF,
      }));
    relationGroups = [...relationGroups, ...relationDefaultGroups];
  }
  await Promise.all(relationGroups.map((relation) => createRelation(context, user, relation)));
  // Audit log
  if (isCreation) {
    const actionUserName = userAuditLabel(element);
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates user \`${actionUserName}\``,
      context_data: { id: element.id, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(element), input: newUser },
    });
  }

  await notify(BUS_TOPICS[ENTITY_TYPE_USER].ADDED_TOPIC, element, user);
  if (newUser.email_template_id) {
    const input = {
      target_user_id: element.id,
      email_template_id: newUser.email_template_id,
    };
    try {
      await sendEmailToUser(context, user, input);
    } catch (_err) {
      logApp.error('Error sending email on user creation', { createdUserID: user.id, emailTemplateId: newUser.email_template_id });
    }
  }
  return element;
};

export const addUser = async (context: AuthContext, user: AuthUser, newUser: AddUserInput) => {
  return createUser(context, user, newUser);
};

export const roleEditField = async (context: AuthContext, user: AuthUser, roleId: string, input: EditInput[]) => {
  const { element } = await updateAttribute<StoreEntity>(context, user, roleId, ENTITY_TYPE_ROLE, input);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for role \`${element.name}\``,
    context_data: { id: roleId, entity_type: ENTITY_TYPE_ROLE, input },
  });
  await roleUsersCacheRefresh(context, user, roleId);
  return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].EDIT_TOPIC, element, user);
};

export const roleAddRelation = async (context: AuthContext, user: AuthUser, roleId: string, input: InternalRelationshipAddInput) => {
  const role = await storeLoadById<BasicStoreEntity>(context, user, roleId, ENTITY_TYPE_ROLE);
  if (!role) {
    throw FunctionalError(`Cannot add the relation, ${ENTITY_TYPE_ROLE} cannot be found.`, { id: roleId });
  }
  if (!isInternalRelationship(input.relationship_type)) {
    throw FunctionalError(`Only ${ABSTRACT_INTERNAL_RELATIONSHIP} can be added through this method, got ${input.relationship_type}.`);
  }
  const finalInput = R.assoc('fromId', roleId, input);
  const relationData = await createRelation(context, user, finalInput);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `adds ${relationData.to.entity_type} \`${extractEntityRepresentativeName(relationData.to)}\` for role \`${role.name}\``,
    context_data: { id: roleId, entity_type: ENTITY_TYPE_ROLE, input: finalInput },
  });
  await roleUsersCacheRefresh(context, user, roleId);
  if (input.relationship_type === RELATION_HAS_CAPABILITY_IN_DRAFT) {
    await addCapabilitiesInDraftUpdatedCount();
  }
  return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].EDIT_TOPIC, relationData, user);
};

export const roleDeleteRelation = async (context: AuthContext, user: AuthUser, roleId: string, toId: string, relationshipType: string) => {
  const role = await storeLoadById<BasicStoreEntity>(context, user, roleId, ENTITY_TYPE_ROLE);
  if (!role) {
    throw FunctionalError('Cannot delete the relation, Role cannot be found.', { id: roleId });
  }
  if (!isInternalRelationship(relationshipType)) {
    throw FunctionalError(`Only ${ABSTRACT_INTERNAL_RELATIONSHIP} can be deleted through this method, got ${relationshipType}.`);
  }
  const deleted = await deleteRelationsByFromAndTo(context, user, roleId, toId, relationshipType, ABSTRACT_INTERNAL_RELATIONSHIP);
  const input = { fromId: roleId, toId, relationship_type: relationshipType };
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `removes ${deleted.to.entity_type} \`${extractEntityRepresentativeName(deleted.to)}\` for role \`${role.name}\``,
    context_data: { id: roleId, entity_type: ENTITY_TYPE_ROLE, input },
  });
  await roleUsersCacheRefresh(context, user, roleId);
  if (input.relationship_type === RELATION_HAS_CAPABILITY_IN_DRAFT) {
    await addCapabilitiesInDraftUpdatedCount();
  }
  return notify(BUS_TOPICS[ENTITY_TYPE_ROLE].EDIT_TOPIC, role, user);
};

const ORG_ADMIN_FORBIDDEN_EDIT_ATTRIBUTES = ['user_email', 'password'];
// User related
export const validateAndNormalizeEmailInput = async (context: AuthContext, userId: string, input: EditInput) => {
  if (input.key === 'user_email') {
    if (!Array.isArray(input.value) || input.value.length !== 1 || typeof input.value[0] !== 'string') {
      throw FunctionalError('The email you have provided is not valid');
    }
    const newEmail = normalizeEmail(input.value[0]);
    if (isEmptyField(newEmail)) {
      throw FunctionalError('The email you have provided is not valid');
    }
    input.value = [newEmail];
    const existingUser = await elLoadBy(context, SYSTEM_USER, 'user_email', newEmail, ENTITY_TYPE_USER);
    if (existingUser && existingUser.internal_id !== userId) {
      throw FunctionalError('User already exists', { user_id: existingUser.internal_id });
    }
  }
};

export const userEditField = async (context: AuthContext, user: AuthUser, userId: string, rawInputs: any[], opts: Parameters<typeof updateAttribute>[5] = {}) => {
  let inputs = [];
  const userToUpdate = await loadUserToUpdateWithAccessCheck(context, user, userId);
  let clearPassword: string | undefined;
  let passwordInput: { key: string; value: unknown[] } | undefined;
  let hasPasswordUpdate = rawInputs.some((input) => input.key === 'password');
  // Switching between user and service account sets or removes the password itself, so a password sent
  // alongside is dropped, whatever the order of the inputs. Same conditions as the two switch branches below
  // (user_service_account is not set on users created before service accounts existed)
  const requestedServiceAccount = rawInputs.find((x) => x.key === 'user_service_account')?.value[0];
  const switchesAccountType = userToUpdate.user_service_account ? requestedServiceAccount === false : requestedServiceAccount === true;
  // While the password history applies, a password change sent with other fields could be refused by one of them
  // after the reuse check ran, which would tell the caller what the check decided without changing anything.
  // Without a history there is nothing to learn, so existing API calls keep working. The one field allowed
  // alongside is the account type switch, which drops the password before any check of its history.
  if (hasPasswordUpdate && isLocalUser(userToUpdate)) {
    const historySettings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
    const passwordInputsCount = rawInputs.filter((input) => input.key === 'password').length;
    const otherInputsCount = rawInputs.filter((input) => input.key !== 'password' && input.key !== 'user_service_account').length;
    if (readPasswordHistoryCount(historySettings) >= 1 && (passwordInputsCount > 1 || otherInputsCount > 0)) {
      throw FunctionalError('The password must be changed on its own', { userId });
    }
  }
  checkDateDisplayInput(rawInputs, 'date_format', 'time_format');
  for (let index = 0; index < rawInputs.length; index += 1) {
    const input = rawInputs[index];
    // The password history is only ever written by the password change below
    if (input.key === 'api_tokens' || input.key === 'password_history') {
      throw ForbiddenAccess();
    }
    if (userToUpdate.external && input.key === 'name') {
      throw FunctionalError('Name cannot be updated for external user', { userId });
    }
    if (userToUpdate.external && input.key === 'user_email') {
      throw FunctionalError('Email cannot be updated for external user', { userId });
    }
    if (userToUpdate.external && input.key === 'password_valid_until') {
      throw FunctionalError('Cannot force password change for external user', { userId });
    }
    // org admin can only edit forbidden attributes on its own user and not other users
    if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES) && ORG_ADMIN_FORBIDDEN_EDIT_ATTRIBUTES.includes(input.key) && user.id !== userId) {
      throw ForbiddenAccess();
    }
    // Check user email is valid and not already used in case of email change
    await validateAndNormalizeEmailInput(context, userId, input);
    if (input.key === 'password') {
      if (switchesAccountType) {
        continue;
      }
      if (!userToUpdate.user_service_account) {
        const userPassword = R.head(input.value)!.toString();
        await checkPasswordFromPolicy(context, userPassword);
        clearPassword = userPassword;
        // Hashed right before the save: a refused attempt costs no hash, and hashing blocks the event loop
        passwordInput = input;
      } else {
        throw FunctionalError('Cannot update password for Service account', { userId });
      }
    }
    if (input.key === 'account_status') {
      // If account status is not active, kill all current user sessions
      if (R.head(input.value) !== ACCOUNT_STATUS_ACTIVE) {
        await killUserSessions(userId);
      }
      // If moving to unexpired status and expiration date is already in the past, reset the value
      if (R.head(input.value) !== ACCOUNT_STATUS_EXPIRED && userToUpdate.account_lock_after_date
        && utcDate().isAfter(userToUpdate.account_lock_after_date)) {
        inputs.push({ key: 'account_lock_after_date', value: [null] });
      }
    }
    if (input.key === 'account_lock_after_date' && utcDate().isAfter(utcDate(R.head(input.value)))) {
      inputs.push({ key: 'account_status', value: [ACCOUNT_STATUS_EXPIRED] });
      await killUserSessions(userId);
    }
    if (input.key === 'draft_context') {
      // draft context might have changed, we need to check draft context exists and refresh session info
      const draftContext = R.head(input.value)?.toString();
      if (draftContext !== undefined && draftContext.length > 0) {
        const draftWorkspaces = await getEntitiesMapFromCache<BasicStoreEntityDraftWorkspace>(context, SYSTEM_USER, ENTITY_TYPE_DRAFT_WORKSPACE);
        const draftWorkspace = draftWorkspaces.get(draftContext);
        if (!draftWorkspace) throw DraftLockedError('Could not find draft workspace');
        if (draftWorkspace.draft_status !== DRAFT_STATUS_OPEN) throw DraftLockedError('Can not move to a draft that is not in an open state');
      }
    }
    if (input.key === 'unit_system') {
      const unit = R.head(input.value)!.toString();
      if (!Object.keys(UnitSystem).map((option) => option.toLowerCase()).includes(unit.toLowerCase())) {
        throw UnsupportedError('Unsupported unit system', { unit });
      }
    }
    // Check language is valid in case of language change
    if (input.key === 'language') {
      if (!(input.value.length === 1 && AVAILABLE_LANGUAGES.includes(input.value[0]))) {
        throw FunctionalError('The language you have provided is not valid');
      }
    }
    if (input.key === 'user_service_account') {
      // orgs admins can't update other users service account status
      if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
        throw ForbiddenAccess();
      }
    }
    // Turn User into Service Account
    if (input.key === 'user_service_account' && !userToUpdate.user_service_account && input.value[0] === true) {
      inputs.push({ key: 'password', value: [null] });
      inputs.push({ key: 'password_history', value: [] });
      await addUserIntoServiceAccountCount();
    }
    // Turn Service Account into User
    if (input.key === 'user_service_account' && userToUpdate.user_service_account && input.value[0] === false) {
      // Password policy may have changed since the service account creation, generate a compliant random password
      const userPassword = await generatePasswordMatchingPolicy(context);
      inputs.push({ key: 'password', value: [bcrypt.hashSync(userPassword)] });
      hasPasswordUpdate = true;
      await addServiceAccountIntoUserCount();
    }
    inputs.push(input);
  }
  // Reset the password validity window whenever the password changes.
  if (hasPasswordUpdate) {
    const passwordValidUntil = await computePasswordValidUntilFromPolicy(context);
    inputs = inputs.filter((input) => input.key !== 'password_valid_until');
    inputs.push({ key: 'password_valid_until', value: [passwordValidUntil] });
  }
  // Editing the draft context (entering/exiting a draft) is a navigation action performed on the
  // user's own entity, which is never part of the draft data. It must run outside of any draft
  // context, otherwise a user who entered a draft they cannot edit would be blocked by the draft
  // authorized-members access check and would be unable to exit it (see issue #16273).
  const isDraftContextEdit = inputs.some((i) => i.key === 'draft_context');
  const editContext = isDraftContextEdit ? { ...context, draft_context: undefined } : context;
  const editUser = isDraftContextEdit ? { ...user, draft_context: undefined } : user;
  // Password history, last before saving so that a refused password changes nothing
  const tracksPasswordHistory = clearPassword !== undefined && isLocalUser(userToUpdate);
  let lock;
  let lockedIds: string[] = [];
  let element: StoreEntityUser;
  try {
    if (tracksPasswordHistory) {
      // Two changes at the same moment would both check and rebuild the same old history, and the second
      // save would drop the first password from it. The user is locked from the check to the save, the same
      // lock the update takes, which it skips through `locks` since this call already holds it.
      lockedIds = getInstanceIds(userToUpdate);
      lock = await lockResources(lockedIds, { draftId: getDraftContext(editContext, editUser) });
      const lockedUser = await storeLoadById<BasicStoreEntityUser>(context, SYSTEM_USER, userId, ENTITY_TYPE_USER);
      if (!lockedUser || !isLocalUser(lockedUser)) {
        throw FunctionalError('Cannot update password for non-local user', { userId });
      }
      const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
      const passwordHistoryCount = readPasswordHistoryCount(settings);
      if (passwordHistoryCount >= 1) {
        await consumePasswordChangeAttempt(userId, user);
        await checkPasswordNotReused(context, user, lockedUser, clearPassword!, passwordHistoryCount);
      }
      inputs.push({ key: 'password_history', value: computeNextPasswordHistory(lockedUser, passwordHistoryCount) });
    }
    // Every check passed: the clear text never goes further than this
    if (passwordInput && clearPassword !== undefined) {
      passwordInput.value = [bcrypt.hashSync(clearPassword)];
    }
    const updateOpts = lockedIds.length > 0 ? { ...opts, locks: [...(opts.locks ?? []), ...lockedIds] } : opts;
    ({ element } = await updateAttribute<StoreEntityUser>(editContext, editUser, userId, ENTITY_TYPE_USER, inputs, updateOpts));
  } finally {
    if (lock) await lock.unlock();
  }
  // Setting an account back to Active also lifts its local authentication lockout
  if (inputs.some((i) => i.key === 'account_status' && R.head(i.value) === ACCOUNT_STATUS_ACTIVE)) {
    await clearLocalAuthLockout(element.user_email);
  }
  // The lockout is keyed on the email: the failures of a previous email must not be inherited by its next owner
  const previousEmail = userToUpdate.user_email;
  if (previousEmail && element.user_email && normalizeEmail(previousEmail) !== normalizeEmail(element.user_email)) {
    await clearLocalAuthLockout(previousEmail);
  }
  // The password history is internal bookkeeping of a password change: it never reaches the audit log
  const auditedInputs = inputs.filter((i) => i.key !== 'password_history');
  const input = updatedInputsToData(element, auditedInputs);
  const personalUpdate = user.id === userId;
  const actionUserName = userAuditLabel(element);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${auditedInputs.map((i) => i.key).join(', ')}\` for ${personalUpdate ? '`themselves`' : `user \`${actionUserName}\``}`,
    context_data: { id: userId, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(element), input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, user);
};

export const deleteBookmark = async (context: AuthContext, user: AuthUser, id: string) => {
  const currentUser = await storeLoadById<BasicStoreEntityUser>(context, user, user.id, ENTITY_TYPE_USER);
  const currentBookmarks = currentUser.bookmarks ? currentUser.bookmarks : [];
  const newBookmarks = R.filter((n) => n.id !== id, currentBookmarks);
  await patchAttribute(context, user, user.id, ENTITY_TYPE_USER, { bookmarks: newBookmarks });
  return id;
};

export const bookmarks = async (context: AuthContext, user: AuthUser, args: QueryBookmarksArgs) => {
  const { first = 10, after, types = [], filters = null, orderBy = null, orderMode = OrderingMode.Asc } = args;
  const currentUser = await storeLoadById<BasicStoreEntityUser>(context, user, user.id, ENTITY_TYPE_USER);
  // handle types
  let bookmarkList = types && types.length > 0
    ? (currentUser.bookmarks ?? []).filter((n) => types.includes(n.type))
    : currentUser.bookmarks || [];
  // handle filters
  if (filters) {
    // check filters are supported
    // i.e. filters can only contain filters with key=entity_type
    if (extractFilterKeys(filters).filter((f) => f !== 'entity_type').length > 0) {
      throw UnsupportedError('Bookmarks widgets only support filter with key=entity_type.');
    }
    // filter the bookmark list according to the filters
    const entityTypeBookmarkTester = {
      entity_type: (data: UserBookmark, filter: Filter) => {
        const values = [data.type]; // data is a bookmark
        return testStringFilter(filter, values);
      },
    };
    bookmarkList = bookmarkList.filter((mark) => testFilterGroup(mark, filters, entityTypeBookmarkTester));
  }
  const filteredBookmarks = [];
  // Clean up bookmarks that no longer exist
  for (const bookmark of bookmarkList) {
    const loadedBookmark = await storeLoadById(context, user, bookmark.id, bookmark.type);
    if (isNotEmptyField(loadedBookmark)) {
      filteredBookmarks.push(loadedBookmark);
    } else {
      await deleteBookmark(context, user, bookmark.id);
    }
  }
  // No bookmarks to fetch
  if (filteredBookmarks.length === 0) {
    return buildPagination(0, null, [], 0);
  }
  const bookmarkIds = filteredBookmarks.map((b) => b.id);
  // Fetch all bookmarks in a single ES query with ordering and pagination
  const connection = await pageEntitiesConnection(context, user, [ABSTRACT_STIX_DOMAIN_OBJECT], {
    ids: bookmarkIds,
    first: first ?? bookmarkIds.length,
    after: after || undefined,
    orderBy: orderBy || undefined,
    orderMode: orderBy ? (orderMode ?? OrderingMode.Asc) : undefined,
  });
  return connection;
};

export const addBookmark = async (context: AuthContext, user: AuthUser, id: string, type: string) => {
  const currentUser = await storeLoadById<BasicStoreEntityUser>(context, user, user.id, ENTITY_TYPE_USER);
  const currentBookmarks = currentUser.bookmarks ? currentUser.bookmarks : [];
  const newBookmarks = R.append(
    { id, type },
    R.filter((n) => n.id !== id, currentBookmarks),
  );
  await patchAttribute(context, user, user.id, ENTITY_TYPE_USER, { bookmarks: newBookmarks });
  return storeLoadById<BasicStoreEntity>(context, user, id, type);
};

const getOwnPasswordHash = (user: Partial<Pick<BasicStoreEntityUser, 'password'>>) => {
  return Object.hasOwn(user, 'password') && typeof user.password === 'string' && user.password.length > 0 ? user.password : undefined;
};

export const meEditField = async (context: AuthContext, user: AuthUser & Partial<Pick<BasicStoreEntityUser, 'external'>>, userId: string, inputs: any[], password: string | null = null) => {
  inputs.forEach((input) => {
    const { key } = input;
    // Check if field can be updated by the user
    if (PROTECTED_USER_ATTRIBUTES.includes(key)) {
      throw ForbiddenAccess();
    }
    // If the user is external, some extra attributes must be protected
    if (user.external && PROTECTED_EXTERNAL_ATTRIBUTES.includes(key)) {
      throw ForbiddenAccess();
    }
    // On MeUser only some fields are updatable
    if (!ME_USER_MODIFIABLE_ATTRIBUTES.includes(key)) {
      throw ForbiddenAccess();
    }
    // A session that must change its expired password can only change the password
    if (context.password_change_required && key !== 'password') {
      throw ForbiddenAccess();
    }
    // The bootstrap wizard is for administrators only
    if (key === 'bootstrap_wizard_skipped' && !isUserHasCapability(user, BYPASS)) {
      throw ForbiddenAccess();
    }
    // The view of each list that holds the columns of the user is saved only when the feature is enabled, and must have the expected structure
    if (key === 'datatable_view_preferences') {
      enforceEnableFeatureFlag(DATATABLE_COLUMNS_FEATURE_FLAG);
      validateViewPreferences(Array.isArray(input.value) && input.value.length === 1 ? input.value[0] : undefined);
    }
  });
  const hasPasswordInput = inputs.some((i) => i.key === 'password');
  // On a password change, confirm with the current password unless the session is flagged for a forced change.
  const forcedPasswordChange = context.password_change_required === true;
  if (hasPasswordInput && !forcedPasswordChange) {
    if (typeof password !== 'string' || password.length === 0) {
      throw FunctionalError('The current password you have provided is not valid');
    }
    // The context user carries no password hash: read it from the database
    const dbUser = await storeLoadById<BasicStoreEntityUser>(context, SYSTEM_USER, userId, ENTITY_TYPE_USER);
    const dbPassword = dbUser ? getOwnPasswordHash(dbUser) : undefined;
    const match = dbPassword !== undefined && bcrypt.compareSync(password, dbPassword);
    if (!match) {
      throw FunctionalError('The current password you have provided is not valid');
    }
  }
  const updatedUser = await userEditField(context, user, userId, inputs);
  // After a forced change, end the other sessions of this user, only once the new password
  // is saved: a refused change leaves everything as it was
  if (hasPasswordInput && forcedPasswordChange) {
    await killOtherUserSessions(userId, context.req?.session?.id);
  }
  return updatedUser;
};

export const isUserTheLastAdmin = (userId: string, authorized_members: AuthorizedMember[] | null | undefined) => {
  if (authorized_members !== null && authorized_members !== undefined) {
    const currentUserIsAdmin = authorized_members.some(({ id, access_right }) => id === userId && access_right === 'admin');
    const anotherUserIsAdmin = authorized_members.some(({ id, access_right }) => id !== userId && access_right === 'admin');

    return currentUserIsAdmin && !anotherUserIsAdmin;
  }
  // if for some reason there is no authorized_member, then nothing prevent from deleting.
  return false;
};

export const deleteAllWorkspaceForUser = async (context: AuthContext, authUser: AuthUser, userId: string) => {
  const userToDeleteAuth = await findById(context, authUser, userId);

  const workspacesToDelete = await fullEntitiesList(context, userToDeleteAuth, [ENTITY_TYPE_WORKSPACE]);

  const workspaceToDeleteIds = workspacesToDelete
    .filter((workspaceEntity) => isUserTheLastAdmin(userId, workspaceEntity.restricted_members))
    .map((workspaceEntity) => workspaceEntity.internal_id);

  if (workspaceToDeleteIds.length > 0) {
    await elRawDeleteByQuery({
      index: READ_INDEX_INTERNAL_OBJECTS,
      refresh: true,
      body: {
        query: {
          bool: {
            must: [
              { term: { 'entity_type.keyword': { value: 'Workspace' } } },
              { terms: { 'internal_id.keyword': workspaceToDeleteIds } },
            ],
          },
        },
      },
    }).catch((err) => {
      throw DatabaseError('[DELETE] Error deleting Workspace for user ', { cause: err, user_id: userId });
    });
  }
  return true;
};

export const deleteAllTriggerAndDigestByUser = async (userId: string) => {
  return await elRawDeleteByQuery({
    index: READ_INDEX_INTERNAL_OBJECTS,
    refresh: true,
    body: {
      query: {
        bool: {
          must: [
            { term: { 'entity_type.keyword': { value: 'Trigger' } } },
            {
              nested: {
                path: authorizedMembers.name,
                query: {
                  term: { [`${authorizedMembers.name}.id.keyword`]: { value: userId } },
                },
              },
            },
          ],
        },
      },
    },
  }).catch((err) => {
    throw DatabaseError('[DELETE] Error deleting Trigger for user', { cause: err, user_id: userId });
  });
};
// The table views of a user are private: once the user is deleted, nobody can read or delete them. They are the views the user
// created, not the ones shared with the user.
export const deleteAllDataTableViewsCreatedByUser = async (userId: string) => {
  return await elRawDeleteByQuery({
    index: READ_INDEX_INTERNAL_OBJECTS,
    refresh: true,
    body: {
      query: {
        bool: {
          must: [
            { term: { 'entity_type.keyword': { value: ENTITY_TYPE_DATATABLE_VIEW } } },
            { term: { 'creator_id.keyword': { value: userId } } },
          ],
        },
      },
    },
  }).catch((err) => {
    throw DatabaseError('[DELETE] Error deleting table views for user', { cause: err, user_id: userId });
  });
};

export const deleteAllNotificationByUser = async (userId: string) => {
  return await elRawDeleteByQuery({
    index: READ_INDEX_INTERNAL_OBJECTS,
    refresh: true,
    body: {
      query: {
        bool: {
          must: [
            { term: { 'entity_type.keyword': { value: 'Notification' } } },
            { term: { 'user_id.keyword': { value: userId } } },
          ],
        },
      },
    },
  }).catch((err) => {
    throw DatabaseError('[DELETE] Error deleting notification for user', { cause: err, user_id: userId });
  });
};

/**
 * Delete a user and related data:
 * - Delete relation
 * - Delete user's Notification, Digests and Triggers (both are Triggers)
 * - Delete user's Investigation and Dashboard (both are Workspace) that are not shared to another 'admin'.
 *
 * User workspace where the user is 'admin' and having other users are deleted too.
 * Only one audit log is create for the user deletion. No audit log for Notification, Triggers, Workspace deletion.
 * @param context
 * @param user the user that is user to call delete
 * @param userId id of user to delete and cleanup data
 * @returns {Promise<*>}
 */
export const userDelete = async (context: AuthContext, user: AuthUser, userId: string) => {
  // check rights
  const userToDelete = await loadUserToUpdateWithAccessCheck(context, user, userId);

  // The four cascades below all select by a reference to the account being deleted. On an account
  // a merge has emptied that is the wrong trade: they are no-ops when the merge moved everything,
  // and destructive when it missed something — a Trigger or a Workspace the merge failed to
  // re-point now belongs to the target, and the cascade deletes it rather than skipping it.
  // Refusing here keeps a coverage gap re-runnable instead of turning it into a deletion.
  // Deliberately not absolute: clearing `merged_into` through the ordinary field patch re-opens
  // this path, so an operator who has checked userMergeSourceDeletionReadiness is never stuck.
  if (isNotEmptyField(userToDelete[USER_MERGED_INTO_FIELD])) {
    throw FunctionalError('This user was merged into another account and cannot be deleted through the ordinary path', {
      userId,
      mergedInto: userToDelete[USER_MERGED_INTO_FIELD],
    });
  }

  await deleteAllTriggerAndDigestByUser(userId);
  await deleteAllNotificationByUser(userId);
  await deleteAllWorkspaceForUser(context, user, userId);
  await deleteAllDataTableViewsCreatedByUser(userId);
  await disablePublicSharingForDeletedUser(context, userId);
  await deleteAllIngestionDeduplicationRulesForUser(context, user, userId);

  const deleted = await deleteElementById<StoreEntityUser>(context, user, userId, ENTITY_TYPE_USER);
  const actionUserName = userAuditLabel(deleted);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes user \`${actionUserName}\``,
    context_data: { id: userId, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(deleted), input: deleted },
  });
  await killUserSessions(userId);
  await notify(BUS_TOPICS[ENTITY_TYPE_USER].DELETE_TOPIC, deleted, user);
  // Last, once the user is deleted and its sessions are gone: a refused deletion never strips a
  // live user of its administration, and a failed clean-up never leaves a session alive. The user
  // is deleted either way, so a failure is logged rather than reported as a failed deletion.
  // Administrators are stored by internal id, whichever id the caller deleted the user with.
  try {
    await organizationAdminRemoveDeletedUser(context, deleted.internal_id);
  } catch (err) {
    logApp.error('Failed to remove a deleted user from the administrators of its organizations', { cause: err, userId });
  }
  return userId;
};

// Organization admins can only manage groups grantable by, and organizations of, their administrated organizations
const checkOrgaAdminCanManageUserRelation = (user: AuthUser, relationshipType: string, toId: string | null | undefined) => {
  if (!isOnlyOrgaAdmin(user)) {
    return;
  }
  if (!toId) {
    throw ForbiddenAccess();
  }
  if (relationshipType === RELATION_MEMBER_OF) {
    const myGrantableGroups = user.administrated_organizations.flatMap((orga) => orga.grantable_groups ?? []);
    if (!myGrantableGroups.includes(toId)) {
      throw ForbiddenAccess();
    }
  } else if (relationshipType === RELATION_PARTICIPATE_TO) {
    if (!isUserAdministratingOrga(user, toId)) {
      throw ForbiddenAccess();
    }
  } else {
    throw ForbiddenAccess();
  }
};

export const userAddRelation = async (context: AuthContext, user: AuthUser, userId: string, input: InternalRelationshipAddInput) => {
  // check the user is accessible
  const userData = await loadUserToUpdateWithAccessCheck(context, user, userId);

  // check the relationship type
  if (!isInternalRelationship(input.relationship_type)) {
    throw FunctionalError(`Only ${ABSTRACT_INTERNAL_RELATIONSHIP} can be added through this method, got ${input.relationship_type}.`);
  }
  checkOrgaAdminCanManageUserRelation(user, input.relationship_type, input.toId);
  const finalInput = R.assoc('fromId', userId, input);
  const relationData = await createRelation(context, user, finalInput);
  const actionUserName = userAuditLabel(userData);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `adds ${relationData.toType} \`${extractEntityRepresentativeName(relationData.to)}\` for user \`${actionUserName}\``,
    context_data: { id: userData.id, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(userData), input: finalInput },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, userData, user).then(() => relationData);
};

export const userDeleteRelation = async (context: AuthContext, user: AuthUser, targetUser: BasicStoreEntityUser, toId: string, relationshipType: string) => {
  if (!isInternalRelationship(relationshipType)) {
    throw FunctionalError(`Only ${ABSTRACT_INTERNAL_RELATIONSHIP} can be deleted through this method.`);
  }
  const { to } = await deleteRelationsByFromAndTo(context, user, targetUser.id, toId, relationshipType, ABSTRACT_INTERNAL_RELATIONSHIP);
  const input = { relationship_type: relationshipType, toId };
  const actionUserName = userAuditLabel(targetUser);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `removes ${to.entity_type} \`${extractEntityRepresentativeName(to)}\` for user \`${actionUserName}\``,
    context_data: { id: targetUser.id, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(targetUser), input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user);
};

export const userIdDeleteRelation = async (context: AuthContext, user: AuthUser, userId: string, toId: string, relationshipType: string) => {
  if (!isInternalRelationship(relationshipType)) {
    throw FunctionalError(`Only ${ABSTRACT_INTERNAL_RELATIONSHIP} can be deleted through this method, got ${relationshipType}.`);
  }
  if (relationshipType === RELATION_PARTICIPATE_TO) {
    return userDeleteOrganizationRelation(context, user, userId, toId);
  }
  checkOrgaAdminCanManageUserRelation(user, relationshipType, toId);
  // check the user is accessible
  const userData = await loadUserToUpdateWithAccessCheck(context, user, userId);
  return userDeleteRelation(context, user, userData, toId, relationshipType);
};

export const userDeleteOrganizationRelation = async (context: AuthContext, user: AuthUser, userId: string, toId: string) => {
  if (isOnlyOrgaAdmin(user)) {
    // When user is organization admin, we make sure she is also admin of organization removed
    if (!isUserAdministratingOrga(user, toId)) {
      throw ForbiddenAccess();
    }
  }
  // check the user is accessible
  const targetUser = await loadUserToUpdateWithAccessCheck(context, user, userId);

  const { to }: { to: BasicStoreBase & Pick<BasicStoreEntityOrganization, 'authorized_authorities'> } = await deleteRelationsByFromAndTo(context, user, userId, toId, RELATION_PARTICIPATE_TO, ABSTRACT_INTERNAL_RELATIONSHIP);
  if (to.authorized_authorities?.includes(userId)) {
    const indexOfMember = to.authorized_authorities.indexOf(userId);
    to.authorized_authorities.splice(indexOfMember, 1);
    const patch = { authorized_authorities: to.authorized_authorities };
    const { element } = await patchAttribute(context, user, toId, ENTITY_TYPE_IDENTITY_ORGANIZATION, patch);
    await notify(BUS_TOPICS[ABSTRACT_STIX_DOMAIN_OBJECT].EDIT_TOPIC, element, user);
  }

  const input = { relationship_type: RELATION_PARTICIPATE_TO, toId };
  const actionUserName = userAuditLabel(targetUser);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `removes ${to.entity_type} \`${extractEntityRepresentativeName(to)}\` for user \`${actionUserName}\``,
    context_data: { id: targetUser.id, entity_type: ENTITY_TYPE_USER, entity_name: userAuditEntityName(targetUser), input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user);
};

type LoginFromProviderOptions = {
  providerGroups?: string[];
  providerOrganizations?: string[];
  preventDefaultGroups?: boolean;
  autoCreateGroup?: boolean;
  extendPlatformGroups?: boolean;
  autoCreateOrganization?: boolean;
  providerGroupsMapping?: { provider: string; platform: string }[];
};

type LoginFromProviderResult = BasicStoreEntityUser & { provider_metadata?: unknown } & Record<string, unknown>;
export const loginFromProvider = async (userInfo: ProviderUserInfo, opts: LoginFromProviderOptions = {}): Promise<LoginFromProviderResult> => {
  const { providerGroups = [], providerOrganizations = [], preventDefaultGroups = false } = opts;
  const { autoCreateGroup = false, extendPlatformGroups = false, autoCreateOrganization = false, providerGroupsMapping = [] } = opts;
  const context = executionContext('login_provider');
  // region test the groups / organization existence and eventually auto create
  if (providerGroups.length > 0) {
    const providerGroupsIds = providerGroups.map((groupName: string) => generateStandardId(ENTITY_TYPE_GROUP, { name: groupName }));
    const groupsFilters: any = {
      mode: 'and',
      filters: [{ key: 'standard_id', values: providerGroupsIds }],
      filterGroups: [],
    };
    const foundGroups = await fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_GROUP], { filters: groupsFilters });
    const foundGroupsNames = foundGroups.map((group) => group.name);
    const newGroupsToCreate: Promise<unknown>[] = [];
    providerGroups.forEach((groupName: string) => {
      if (!foundGroupsNames.includes(groupName)) {
        if (!autoCreateGroup) {
          throw ForbiddenAccess('[SSO] Can\'t login. The user has groups that don\'t exist and auto_create_group = false.');
        } else {
          newGroupsToCreate.push(addGroup(context, SYSTEM_USER, { name: groupName }));
        }
      }
    });
    await Promise.all(newGroupsToCreate);
  }
  if (providerOrganizations.length > 0) {
    const providerOrganizationIds = providerOrganizations.map((orgName: string) => generateStandardId(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: orgName, identity_class: 'organization' }));
    const organizationsFilters: any = {
      mode: 'and',
      filters: [{ key: 'standard_id', values: providerOrganizationIds }],
      filterGroups: [],
    };
    const foundOrganizations = await fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_IDENTITY_ORGANIZATION], { filters: organizationsFilters });
    const foundOrganizationsNames = foundOrganizations.map((group) => group.name);
    const newOrganizationsToCreate: Promise<unknown>[] = [];
    providerOrganizations.forEach((organizationName: string) => {
      if (!foundOrganizationsNames.includes(organizationName)) {
        if (!autoCreateOrganization) {
          throw ForbiddenAccess('[SSO] Can\'t login. The user has organizations that don\'t exist and auto_create_organization = false.');
        } else {
          newOrganizationsToCreate.push(addOrganization(context, SYSTEM_USER, { name: organizationName }));
        }
      }
    });
    await Promise.all(newOrganizationsToCreate);
  }
  // endregion
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const { email, name: providedName, firstname, lastname } = userInfo;
  if (isEmptyField(email)) {
    throw ForbiddenAccess('User email not provided');
  }
  const userEmail = normalizeEmail(email);
  const name = isEmptyField(providedName) ? userEmail : providedName;
  const user = await elLoadBy<BasicStoreEntityUser>(context, SYSTEM_USER, 'user_email', userEmail, ENTITY_TYPE_USER);
  if (!user) {
    // If user doesn't exist, create it. Providers are trusted
    const newUser = { name, firstname, lastname, user_email: userEmail, external: true, prevent_default_groups: preventDefaultGroups };
    return addUser(context, SYSTEM_USER, newUser).then(() => {
      // After user creation, reapply login to manage roles and groups
      return loginFromProvider(userInfo, opts);
    });
  }
  // Update the basic information
  // A local user switching to SSO has no local password history to keep
  const clearsPasswordHistory = isNotEmptyField(user.password_history);
  const patch = { name, firstname, lastname, external: true, ...(clearsPasswordHistory ? { password_history: [] } : {}) };
  const { element } = await patchAttribute<StoreEntityUser>(context, SYSTEM_USER, user.id, ENTITY_TYPE_USER, patch);
  // region Update the groups
  // If groups are specified here, that overwrite the default assignation
  if (providerGroups.length > 0) {
    // 01 - Delete group relations from the user
    const userGroups = await fullEntitiesThroughRelationsToList<BasicGroupEntity>(context, SYSTEM_USER, user.id, RELATION_MEMBER_OF, ENTITY_TYPE_GROUP);
    let deleteGroups = userGroups.filter((o) => !providerGroups.includes(o.name));
    if (extendPlatformGroups) {
      // swap to delete groups that are managed by the provider that aren't in the provided groups
      const providerManagedGroups = providerGroupsMapping.map((mapping) => mapping.platform).filter((group: string) => !providerGroups.includes(group));
      deleteGroups = userGroups.filter((o) => providerManagedGroups.includes(o.name));
    }
    for (let index = 0; index < deleteGroups.length; index += 1) {
      const deleteGroup = deleteGroups[index];
      await userDeleteRelation(context, SYSTEM_USER, user, deleteGroup.id, RELATION_MEMBER_OF);
    }
    // 02 - Create groups from providers
    const createGroups = providerGroups.filter((n: string) => !userGroups.map((o) => o.name).includes(n));
    if (createGroups.length > 0) {
      const groupsCreation = createGroups.map((group: string) => assignGroupToUser(context, SYSTEM_USER, user.id, group));
      await Promise.all(groupsCreation);
    }
  }
  // endregion
  // region Update the organizations
  // If organizations are specified here, that overwrite the default assignation
  if (providerOrganizations.length > 0) {
    // 01 - Delete all organizations no longer assign to the user
    const userOrganizations = await fullEntitiesThroughRelationsToList<BasicStoreEntityOrganization>(
      context,
      SYSTEM_USER,
      user.id,
      RELATION_PARTICIPATE_TO,
      ENTITY_TYPE_IDENTITY_ORGANIZATION,
    );
    const deleteOrganizations = userOrganizations.filter((o) => !providerOrganizations.includes(o.name));
    for (let index = 0; index < deleteOrganizations.length; index += 1) {
      const userOrganization = deleteOrganizations[index];
      await userDeleteRelation(context, SYSTEM_USER, user, userOrganization.id, RELATION_PARTICIPATE_TO);
    }
    // 02 - Create organizations if needed
    const createOrganizations = providerOrganizations.filter((n: string) => !userOrganizations.map((o) => o.name).includes(n));
    if (createOrganizations.length > 0) {
      const organizationsCreation = createOrganizations.map((orga: string) => {
        if (orga === PLATFORM_ORGANIZATION && settings.platform_organization) {
          return assignOrganizationToUser(context, SYSTEM_USER, user.id, settings.platform_organization);
        }
        return assignOrganizationNameToUser(context, SYSTEM_USER, user.id, orga);
      });
      await Promise.all(organizationsCreation);
    }
  }
  // endregion
  await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, SYSTEM_USER);
  return { ...element, provider_metadata: userInfo.provider_metadata };
};

export const getUserByEmail = async (email: string) => {
  const context = executionContext('login');
  return await elLoadBy<BasicStoreEntityUser>(context, SYSTEM_USER, 'user_email', normalizeEmail(email), ENTITY_TYPE_USER);
};

const isAccountDisabled = (user: BasicStoreEntityUser) => {
  if (user.account_status !== ACCOUNT_STATUS_ACTIVE) return true;
  return !!user.account_lock_after_date && utcDate().isAfter(utcDate(user.account_lock_after_date));
};

/**
 * Checks if the IP whitelist should block this user (undefined for an unknown email).
 * If blocked, throws an AuthenticationFailure with the IP blocked message.
 * The middleware will block any subsequent requests from this IP.
 */
const checkIpWhitelistOnLogin = async (sourceIp: string | undefined, userId: string | undefined) => {
  // Global kill switch via configuration file (app:ip_whitelist_enabled)
  const ipWhitelistConfEnabled = conf.get('app:ip_whitelist_enabled') ?? true;
  if (!ipWhitelistConfEnabled) return;
  const context = executionContext('ip-whitelist-login-check');
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  if (!settings?.platform_ip_whitelist_enabled) return;
  const whitelist = settings.platform_ip_whitelist;
  if (!whitelist || whitelist.length === 0) return;

  if (!sourceIp) return;

  // If IP matches whitelist, allow
  if (ipMatchesWhitelist(sourceIp, whitelist)) return;

  // Check exclusion list
  const exclusionIds = settings.platform_ip_whitelist_exclusion_ids;
  if (userId && isNotEmptyField(exclusionIds)) {
    const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
    const fullUser = platformUsers.get(userId);
    if (fullUser && isUserExcluded(fullUser, exclusionIds)) {
      return;
    }
  }

  logApp.warn('[IP_WHITELIST] Login rejected for IP', { ip: sourceIp, user_id: userId });
  // Use AuthenticationFailure so the error is handled like a login failure
  // and properly displayed in the login form
  throw AuthenticationFailure('Your IP address is not allowed to access this platform', { ip_not_allowed: true });
};

const isIpNotAllowedError = (error: unknown) => {
  return (error as { extensions?: { data?: { ip_not_allowed?: boolean } } } | undefined)?.extensions?.data?.ip_not_allowed === true;
};

// The permanent final action of the lockout sets the account to Locked, which kills its sessions and rejects its API tokens.
// Service accounts are never locked, so that their connectors keep working, and external users neither,
// as it would also block their real login.
export const lockAccountAfterFailedAttempts = async (user: Pick<BasicStoreEntityUser, 'id' | 'account_status' | 'user_service_account' | 'external'>) => {
  const isLockable = !user.user_service_account && !user.external;
  if (!isLockable || user.account_status !== ACCOUNT_STATUS_ACTIVE) {
    return;
  }
  const context = executionContext('local_auth_lockout');
  // The lock is already set in Redis: a failure here is only logged, so that the caller still publishes the lock and throws its error
  try {
    await userEditField(context, SYSTEM_USER, user.id, [{ key: 'account_status', value: [ACCOUNT_STATUS_LOCKED] }]);
  } catch (error) {
    logApp.error('Local authentication lockout: the account cannot be set to Locked', { cause: error, user_id: user.id });
  }
};

// A failed local login whose lockout consequences wait for the other form providers.
// With force_local, the local is tried before them: an LDAP user then fails locally first, and that failure only counts
// if every provider fails too. settle applies it (Locked account, lock event and emails) and returns the error to throw,
// release undoes the attempt
export class DeferredLocalAuthFailure extends Error {
  constructor(readonly settle: () => Promise<Error>, readonly release: () => Promise<void>) {
    super('Local authentication failed, its lockout is deferred');
  }
}

// countsAttempt is false for the login form when the local auth is disabled: the password cannot log in,
// so its attempts must neither be counted nor lock an account that logs in with another provider
// source tells where the attempt comes from (login form or Basic auth), for the activity event of a lock
// checkAccount can refuse the account as soon as it is loaded: neither counted nor its password checked
export const login = async (
  email: string,
  password: string,
  sourceIp?: string,
  { countsAttempt = true, source = 'form', checkAccount, deferFailure = false }: {
    countsAttempt?: boolean;
    source?: UserLockSource;
    checkAccount?: (user: BasicStoreEntityUser | undefined) => void;
    deferFailure?: boolean;
  } = {},
) => {
  const user = await getUserByEmail(email);
  checkAccount?.(user);
  // Undefined when the local authentication lockout is disabled, and for the built-in admin
  const lockout = countsAttempt ? await loadLocalAuthLockout(email, user?.id) : undefined;
  // An IP that the whitelist blocks is rejected before the attempt is counted, so that it cannot lock any account.
  // As the attempt is not counted, the password is not checked either.
  if (lockout) {
    await checkIpWhitelistOnLogin(sourceIp, user?.id);
  }
  // The attempt is counted before the password is checked, and during a lock the password is not even checked
  const attempt = await lockout?.recordAttempt();
  const dbPassword = user ? getOwnPasswordHash(user) : undefined;
  // With the lockout, an inactive or expired account is rejected without checking its password.
  // The failure is counted like a wrong password, so that the account cannot be told apart from an unknown email.
  // A service account has no password to check.
  const isPasswordChecked = !!user && !!dbPassword && !(lockout && isAccountDisabled(user));
  if (!user || !dbPassword || !isPasswordChecked || !bcrypt.compareSync(password, dbPassword)) {
    const settle = async () => {
      if (!attempt) {
        return AuthenticationFailure();
      }
      // A deferred failure is settled once the other providers answered: a login accepted or an administrator reset
      // may have deleted its lock meanwhile, which must not come back. Without its lock (also below the max attempts),
      // it is a usual failure. The account may also have become external (LDAP login), so it is reloaded before being locked
      if (deferFailure && !(await attempt.holdsLock())) {
        return AuthenticationFailure();
      }
      if (user && attempt.locksAccount) {
        await lockAccountAfterFailedAttempts(deferFailure ? (await getUserByEmail(email)) ?? user : user);
      }
      return attempt.reject({ source, ip: sourceIp });
    };
    // The attempt is already counted, so that parallel guesses stay capped: only its consequences wait
    if (deferFailure && attempt) {
      throw new DeferredLocalAuthFailure(settle, attempt.release);
    }
    throw await settle();
  }
  // A right password is not a failure: its attempt is undone, the other failures are kept.
  // The caller clears the lockout once the login is fully accepted (IP whitelist, local auth enabled, API access, MFA)
  await attempt?.release();
  return user;
};

export const otpUserGeneration = (user: AuthUser) => {
  const secret = totp.generateSecret();
  const uri = totp.generateURI({ label: user.user_email, issuer: 'OpenCTI', secret });
  return { secret, uri };
};

export const userAddIndividual = async (context: AuthContext, user: AuthUser) => {
  const targetUser = await findById(context, user, user.id);
  const individualInput = { name: targetUser.name, contact_information: targetUser.user_email };
  // We need to bypass validation here has we maybe not setup all require fields
  const individual = await addIndividual(context, targetUser, individualInput, { bypassValidation: true });
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user).then(() => individual);
};

export const resolveUserIndividual = async (context: AuthContext, user: AuthUser) => {
  if (INTERNAL_USERS[user.id]) {
    return undefined;
  }
  if (user.individual_id === undefined) {
    const individual = await userAddIndividual(context, user);
    return individual.id;
  }
  return user.individual_id;
};

type OtpSessionRequest = { ip?: string; session: { user: { otp_validated?: boolean }; save: () => void; session_provider?: string } };
export const otpUserActivation = async (context: AuthContext & { req: OtpSessionRequest }, user: AuthUser, { secret, code }: UserOtpActivationInput) => {
  // User activation can only be done if otp is not already activated
  if (user.otp_activated) {
    throw UnsupportedError('You need to deactivate your current 2FA before generating a new one');
  }
  const { valid } = await totp.verify({ secret, token: code });
  if (valid) {
    const patch = { otp_activated: true, otp_secret: secret, otp_qr: '' };
    const { element } = await patchAttribute(context, user, user.id, ENTITY_TYPE_USER, patch);
    context.req.session.user.otp_validated = valid;
    return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, user);
  }
  throw AuthenticationFailure();
};

export const otpUserDeactivation = async (context: AuthContext, user: AuthUser, id: string) => {
  if (!context.user_with_session) {
    throw UnsupportedError('You need to deactivate your current 2FA in a valid user session');
  }
  const patch = { otp_activated: false, otp_secret: '' };
  const { element } = await patchAttribute(context, user, id, ENTITY_TYPE_USER, patch);
  return notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, user);
};

type PassportAuthenticationResult = { user: BasicStoreEntityUser | false | undefined; provider: string };
export const sessionLogin = async (context: AuthContext, input: UserLoginInput) => {
  // We need to iterate on each provider to find one that validated the credentials
  let loggedUser;
  // don't send error immediately until all providers have failed
  const deferredErrors: (() => void)[] = [];
  const body = { username: input.email, password: input.password };
  const formProviders = R.filter((p) => p.type === 'FORM', PROVIDERS);
  const settings = await getSettings(context) as Pick<BasicStoreSettings, 'local_auth'>;
  // Local auth can be force to be enabled in env with force_local, in which case any other configuration is bypass
  const isLocalAuthForced = isLocalAuthForcedEnabledFromEnv();
  const isLocalAuthEnabled = isLocalAuthForced || !!settings.local_auth?.enabled;
  let localError: unknown;
  const tryLocal = async ({ deferFailure = false } = {}) => {
    // The source IP is checked against the IP whitelist before the lockout counts the attempt.
    // With the local auth disabled, only the built-in admin can log in here: the attempts are not counted
    const { user, provider } = await new Promise<PassportAuthenticationResult>((resolve) => {
      passport.authenticate(LOCAL_STRATEGY_IDENTIFIER, {}, (err: unknown, authUser: BasicStoreEntityUser | false | undefined, info: unknown) => {
        localError = err;
        if (err || info) {
          logApp.warn('Token authenticate error', { cause: err, info, provider: LOCAL_STRATEGY_IDENTIFIER });
        }
        resolve({ user: authUser, provider: LOCAL_STRATEGY_IDENTIFIER });
      })({ body, ip: context.req?.ip, isLocalAuthEnabled, deferFailure });
    });
    if (user && (isLocalAuthEnabled || user.id === OPENCTI_ADMIN_UUID)) {
      await checkIpWhitelistOnLogin(context.req?.ip, user.id);
      // The right password already undid its own attempt in login(). With MFA, the other failures are kept
      // until a valid MFA code, otherwise logging in again would reset them between MFA guesses
      return sessionAuthenticateUser(context, context.req!, user, provider);
    }
    return undefined;
  };
  // force_local is a recovery mode: the local is tried first, so that a faulty provider (an LDAP that never answers) cannot block it.
  // Its failure only counts in the lockout if the other form providers fail too
  if (isLocalAuthForced) {
    loggedUser = await tryLocal({ deferFailure: formProviders.length > 0 });
  }
  // Then the registered form providers (tried first, unless the local is forced)
  for (let index = 0; !loggedUser && index < formProviders.length; index += 1) {
    const auth = formProviders[index];
    const { user, provider } = await new Promise<PassportAuthenticationResult>((resolve) => {
      const onResult = (err: unknown, authUser: BasicStoreEntityUser | false | undefined, info: unknown) => {
        if (err || info) {
          // @ts-expect-error _strategy is an undocumented passport API
          const authLogger = passport._strategy(auth.provider).logger;
          if (authLogger) {
            deferredErrors.push(authLogger.deferError('Authentication error', { info }, err));
          } else {
            logApp.warn('Token authenticate error', { cause: err, info, provider: auth.provider });
          }
        }
        resolve({ user: authUser, provider: auth.provider });
      };
      // A provider can also throw, as an LDAP with an invalid url: it is a failure, the next one is tried
      try {
        passport.authenticate(auth.provider, {}, onResult)({ body });
      } catch (err) {
        logApp.warn('Form provider failed to authenticate', { cause: err, provider: auth.provider });
        onResult(err, false, undefined);
      }
    });
    // As soon as credential is validated, stop looking for another provider
    if (user) {
      await checkIpWhitelistOnLogin(context.req?.ip, user.id);
      loggedUser = await sessionAuthenticateUser(context, context.req!, user, provider);
      // The local lockout never blocks other providers. The session clears the lockout of the user email,
      // but the counter is keyed on what was typed, which can be another identifier (LDAP uid).
      // With MFA, only a valid MFA code clears it.
      if (!loggedUser.otp_activated) {
        await clearLocalAuthLockout(input.email);
      }
    }
  }
  // Try local is activated
  if (!loggedUser && !isLocalAuthForced) {
    loggedUser = await tryLocal();
  }
  if (localError instanceof DeferredLocalAuthFailure) {
    // Another provider logged the user in: the local failure is undone. Otherwise it counts, and can lock
    if (loggedUser) {
      await localError.release();
    } else {
      localError = await localError.settle();
    }
  }
  if (loggedUser) {
    // After session creation, check if the password is expired.
    // The session is kept so the user can call meEdit to set a new password.
    if (isPasswordExpired(loggedUser, { localPassword: isLocalPasswordSession(context.req?.session) })) {
      throw PasswordChangeRequired();
    }
    // [SECURITY] api_token plaintext is no longer returned from the login mutation.
    // The session has been created above; the token value must not be exposed via this endpoint.
    return null;
  } else {
    deferredErrors.forEach((d) => d());
  }
  const auditUser = userWithOrigin(context.req!, { user_email: input.email } as AuthUser);
  await publishUserAction({
    user: auditUser,
    event_type: 'authentication',
    event_scope: 'login',
    event_access: 'administration',
    status: 'error',
    context_data: { username: ENABLED_DEMO_MODE ? REDACTED_USER.name : input.email, provider: 'form' },
  });
  // User cannot be authenticated in any providers
  logAuthInfo('User cannot be authenticated in any providers', EnvStrategyType.STRATEGY_LOCAL, { username: input.email });
  // With the lockout, a blocked IP is rejected before the password is checked, so that the user knows why
  if (isIpNotAllowedError(localError)) {
    throw localError;
  }
  // A local lock is returned as is, so that the login form can show it with the remaining time.
  // Only when the local auth is the only form login: otherwise the email can belong to another provider, never blocked by the local lock
  if (isLocalAuthEnabled && formProviders.length === 0 && isLocalAuthLockedError(localError)) {
    throw localError;
  }
  throw AuthenticationFailure();
};

export const otpUserLogin = async (req: OtpSessionRequest, user: AuthUser, { code }: UserOtpLoginInput) => {
  if (!user.otp_activated) {
    throw AuthenticationFailure();
  }
  // A failed MFA code counts like a failed password, so that the second factor cannot be brute-forced.
  // After a local password, the code is counted before it is checked and rejected during a lock.
  // After another provider (LDAP, SSO), the local lock never blocks the login: only a failed code is counted
  const lockout = await loadLocalAuthLockout(user.user_email, user.id);
  const isLocalSession = req.session.session_provider === LOCAL_STRATEGY_IDENTIFIER;
  const localAttempt = isLocalSession ? await lockout?.recordAttempt() : undefined;
  const { valid } = await totp.verify({ secret: user.otp_secret!, token: code });
  if (!valid) {
    const attempt = localAttempt ?? await lockout?.recordAttempt();
    if (attempt?.locksAccount) {
      const lockedUser = await getUserByEmail(user.user_email);
      if (lockedUser) {
        await lockAccountAfterFailedAttempts(lockedUser);
      }
    }
    throw attempt ? await attempt.reject({ source: 'mfa', ip: req.ip }) : AuthenticationFailure();
  }
  // Also when the lockout is disabled, so that enabling it again never brings back an old lock
  await clearLocalAuthLockout(user.user_email);
  req.session.user.otp_validated = valid;
  req.session.save();
  return valid;
};

const virtualOrganizationAdminCapability = {
  id: uuid(),
  standard_id: `capability--${uuid()}`,
  name: VIRTUAL_ORGANIZATION_ADMIN,
  entity_type: 'Capability',
  parent_types: ['Basic-Object', 'Internal-Object'],
  created_at: Date.now(),
  updated_at: Date.now(),
};

export const isSensitiveChangesAllowed = (userId: string, roles: Array<Pick<BasicStoreEntity, 'id'> & { can_manage_sensitive_config?: boolean }>) => {
  if (userId === OPENCTI_ADMIN_UUID) {
    return true;
  }
  return roles.some(({ can_manage_sensitive_config }) => can_manage_sensitive_config);
};

type UserAuthRelations = { organizationIds?: string[]; groupIds?: string[] };
type ResolvedAuthGroup = BasicGroupEntity & Group & GroupWithShareableMarkings & { default_hidden_types?: string[]; no_creators?: boolean; restrict_delete?: boolean };
type ResolvedAuthRole = BasicStoreEntity & { can_manage_sensitive_config?: boolean };
type ResolvedAuthCapability = Pick<BasicCapabilityEntity, 'name'> & { id: string; standard_id: string; internal_id?: string };
type ResolvedAuthOrganization = BasicStoreEntityOrganization & { default_hidden_types?: string[] };

export const buildCompleteUsers = async (context: AuthContext, clients: any) => {
  const resolvedUsers = [];
  const markingsMap = await getEntitiesMapFromCache<BasicStoreEntityMarkingDefinition>(context, SYSTEM_USER, ENTITY_TYPE_MARKING_DEFINITION);
  const contactInformationFilter = { mode: 'and', filters: [{ key: 'contact_information', values: clients.map((c: any) => c.user_email) }], filterGroups: [] };
  const individualArgs: any = { indices: [READ_INDEX_STIX_DOMAIN_OBJECTS], filters: contactInformationFilter, noFiltersChecking: true };
  const individualsPromise = fullEntitiesList(context, SYSTEM_USER, [ENTITY_TYPE_IDENTITY_INDIVIDUAL], individualArgs);
  const authRelationships = [RELATION_PARTICIPATE_TO, RELATION_MEMBER_OF, RELATION_HAS_CAPABILITY, RELATION_HAS_CAPABILITY_IN_DRAFT, RELATION_HAS_ROLE, RELATION_ACCESSES_TO];
  const relations = await fullRelationsList(context, SYSTEM_USER, authRelationships, { indices: READ_RELATIONSHIPS_INDICES });
  const users = new Map<string, UserAuthRelations>();
  const roleIds = new Set<string>();
  const groupIds = new Set<string>();
  const capabilityIds = new Set<string>();
  const organizationIds = new Set<string>();
  const groupsRoles = new Map<string, string[]>();
  const groupsMarkings = new Map<string, string[]>();
  const rolesCapabilities = new Map<string, string[]>();
  const rolesCapabilitiesInDraft = new Map<string, string[]>();
  for (let index = 0; index < relations.length; index += 1) {
    await doYield();
    const { fromId, entity_type, toId } = relations[index];
    // group <- RELATION_ACCESSES_TO -> marking
    if (entity_type === RELATION_ACCESSES_TO) {
      if (groupsMarkings.has(fromId)) {
        const markings = groupsMarkings.get(fromId);
        groupsMarkings.set(fromId, [...(markings ?? []), toId]);
      } else {
        groupsMarkings.set(fromId, [toId]);
      }
    }
    // user <- RELATION_PARTICIPATE_TO -> organization
    if (entity_type === RELATION_PARTICIPATE_TO) {
      organizationIds.add(toId);
      if (users.has(fromId)) {
        const user = users.get(fromId)!;
        if (user.organizationIds) {
          user.organizationIds.push(toId);
        } else {
          user.organizationIds = [toId];
        }
        users.set(fromId, user);
      } else {
        users.set(fromId, { organizationIds: [toId] });
      }
    }
    // user <- RELATION_MEMBER_OF -> group
    if (entity_type === RELATION_MEMBER_OF) {
      groupIds.add(toId);
      if (users.has(fromId)) {
        const user = users.get(fromId)!;
        if (user.groupIds) {
          user.groupIds.push(toId);
        } else {
          user.groupIds = [toId];
        }
        users.set(fromId, user);
      } else {
        users.set(fromId, { groupIds: [toId] });
      }
    }
    // role <- RELATION_HAS_CAPABILITY -> capability
    if (entity_type === RELATION_HAS_CAPABILITY) {
      roleIds.add(fromId);
      capabilityIds.add(toId);
      if (rolesCapabilities.has(fromId)) {
        const capabilities = rolesCapabilities.get(fromId);
        rolesCapabilities.set(fromId, [...(capabilities ?? []), toId]);
      } else {
        rolesCapabilities.set(fromId, [toId]);
      }
    }

    // role <- RELATION_HAS_CAPABILITY_IN_DRAFT -> capability
    if (entity_type === RELATION_HAS_CAPABILITY_IN_DRAFT) {
      roleIds.add(fromId);
      capabilityIds.add(toId);
      if (rolesCapabilitiesInDraft.has(fromId)) {
        const capabilities = rolesCapabilitiesInDraft.get(fromId);
        rolesCapabilitiesInDraft.set(fromId, [...(capabilities ?? []), toId]);
      } else {
        rolesCapabilitiesInDraft.set(fromId, [toId]);
      }
    }

    // group <- RELATION_HAS_ROLE -> role
    if (entity_type === RELATION_HAS_ROLE) {
      groupIds.add(fromId);
      roleIds.add(toId);
      if (groupsRoles.has(fromId)) {
        const roles = groupsRoles.get(fromId);
        groupsRoles.set(fromId, [...(roles ?? []), toId]);
      } else {
        groupsRoles.set(fromId, [toId]);
      }
    }
  }
  const ids = [...Array.from(groupIds), ...Array.from(roleIds), ...Array.from(organizationIds), ...Array.from(capabilityIds)];
  const resolvedObject = await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids);
  const individuals = await individualsPromise;
  const individualMap = new Map();
  for (let indexIndividual = 0; indexIndividual < individuals.length; indexIndividual += 1) {
    const individual = individuals[indexIndividual];
    individualMap.set(individual.contact_information, individual);
  }
  for (let userIndex = 0; userIndex < clients.length; userIndex += 1) {
    const client = clients[userIndex];
    const user = users.get(client.internal_id);
    const groups = (user?.groupIds ?? []).map((groupId: string) => resolvedObject[groupId] as ResolvedAuthGroup)
      .filter((e) => isNotEmptyField(e));
    const roles = R.uniq(groups.map((group) => groupsRoles.get(group.internal_id)).flat())
      .map((roleId) => resolvedObject[roleId!] as ResolvedAuthRole).filter((e) => isNotEmptyField(e));
    const markings = R.uniq(groups.map((group) => groupsMarkings.get(group.internal_id)).flat())
      .map((markingId) => markingsMap.get(markingId!)).filter((e) => isNotEmptyField(e));
    const canManageSensitiveConfig = { can_manage_sensitive_config: isSensitiveChangesAllowed(client.id, roles) };
    const capabilities = R.uniq(roles.map((role) => rolesCapabilities.get(role.internal_id)).flat())
      .map((capabilityId) => resolvedObject[capabilityId!] as ResolvedAuthCapability).filter((e) => isNotEmptyField(e));
    const capabilitiesInDraft = R.uniq(roles.map((role) => rolesCapabilitiesInDraft.get(role.internal_id)).flat())
      .map((capabilityId) => resolvedObject[capabilityId!] as ResolvedAuthCapability).filter((e) => isNotEmptyField(e));
    // Force push the bypass for default admin
    const withoutBypass = !capabilities.some((c) => c.name === BYPASS);
    if (client.internal_id === OPENCTI_ADMIN_UUID && withoutBypass) {
      const id = generateStandardId(ENTITY_TYPE_CAPABILITY, { name: BYPASS });
      capabilities.push({ id, standard_id: id, internal_id: id, name: BYPASS });
    }
    const isByPass = R.find((s) => s.name === BYPASS, capabilities) !== undefined;
    const organizations = (user?.organizationIds ?? []).map((organizationId: string) => resolvedObject[organizationId] as ResolvedAuthOrganization)
      .filter((e) => isNotEmptyField(e) && e.entity_type === ENTITY_TYPE_IDENTITY_ORGANIZATION);
    const defaultHiddenTypesGroups = getDefaultHiddenTypes(groups);
    const defaultHiddenTypesOrgs = getDefaultHiddenTypes(organizations);
    const default_hidden_types = uniq(defaultHiddenTypesGroups.concat(defaultHiddenTypesOrgs));
    const administrated_organizations = organizations.filter((o) => (o.authorized_authorities ?? []).includes(client.id));
    const effective_confidence_level = computeUserEffectiveConfidenceLevel({ ...client, groups, capabilities });
    const no_creators = groups.filter((g) => g.no_creators).length === groups.length;
    const restrict_delete = !isByPass && groups.filter((g) => g.restrict_delete).length === groups.length;
    const marking = await getUserAndGlobalMarkings(context, client.id, groups, markings, capabilities);
    if (administrated_organizations.length > 0) {
      capabilities.push(virtualOrganizationAdminCapability);
    }
    resolvedUsers.push({
      // Password hashes stay in the database: a context user, the user cache and the session never carry them
      ...withoutUserSecrets(client),
      ...canManageSensitiveConfig,
      roles,
      capabilities,
      capabilitiesInDraft,
      default_hidden_types,
      groups,
      organizations,
      administrated_organizations,
      otp_activated: client.otp_activated ?? false,
      individual_id: individualMap.get(client.user_email)?.internal_id,
      effective_confidence_level,
      no_creators,
      restrict_delete,
      allowed_marking: marking.user,
      default_marking: marking.default,
      max_shareable_marking: marking.max_shareable,
    });
  }
  return resolvedUsers;
};

export const buildCompleteUser = async (context: AuthContext, client: Omit<BasicStoreEntityUser, 'password'> | null | undefined) => {
  if (!client) {
    return undefined;
  }
  const users = await buildCompleteUsers(context, [client]);
  return users[0];
};

export const resolveUserByIdFromCache = async (context: AuthContext, id: string) => {
  if (INTERNAL_USERS[id]) return INTERNAL_USERS[id];
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  return platformUsers.get(id);
};

export const resolveUserById = async (context: AuthContext, id: string) => {
  if (INTERNAL_USERS[id]) return INTERNAL_USERS[id];
  const client = await storeLoadById<BasicStoreEntityUser>(context, SYSTEM_USER, id, ENTITY_TYPE_USER);
  return buildCompleteUser(context, client);
};

export const authenticateUserByBasicAuth = async (context: AuthContext, req: OriginRequest, basicAuth: { username: string; password: string }) => {
  // Refused before login(): the password is never checked and the attempt is never counted
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  checkApiBasicAuthAllowed(settings);
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const loggedUser = await login(basicAuth.username, basicAuth.password, req.ip, {
    source: 'basic_auth',
    checkAccount: (account) => checkApiBasicAuthTwoFactor(settings, account),
  });
  const user = platformUsers.get(loggedUser.id);
  if (user) {
    if (!isUserHasCapability(user, 'APIACCESS_USEBASICAUTH')) {
      // The password was right, so login() already undid its attempt, but the login is not accepted: the other failures are kept
      throw ForbiddenAccess('You are not allowed to use API basic auth');
    }
    await clearLocalAuthLockout(basicAuth.username);
    const authenticatedUser = await internalAuthenticateUser(context, req, user, { localPassword: true });
    // After a successful login only, from the account just loaded by login() rather than from the cache
    warnApiBasicAuthTwoFactor(loggedUser, settings);
    return authenticatedUser;
  }
  throw FunctionalError('Cannot identify user with basic auth');
};

type XtmJwtClaims = Pick<JWTPayload, 'sub'> & { iss: string; email?: string };

export const authenticateUserByJWT = async (context: AuthContext, req: OriginRequest, token: string) => {
  const verified = await verifyXtmJwt(token);
  const { iss, sub, email } = verified.payload as XtmJwtClaims;

  // Own token: sub is the user id
  if (isOwnIssuer(iss)) {
    if (!sub) {
      throw AuthenticationFailure('JWT missing sub claim');
    }
    return await authenticateUserByUserId(context, req, sub);
  }

  // External trusted issuer: resolve user through email claim
  if (!email) {
    throw AuthenticationFailure('Trusted issuer JWT missing email claim');
  }
  return await authenticateUserByEmail(context, req, email);
};

const authenticateUserByEmail = async (context: AuthContext, req: OriginRequest, email: string) => {
  const user = await getUserByEmail(email);
  if (!user) {
    throw AuthenticationFailure('JWT email does not match any user', { email });
  }
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const cacheUser = platformUsers.get(user.id);
  if (!cacheUser) {
    throw AuthenticationFailure('Cannot identify user with email', { email });
  }
  return internalAuthenticateUser(context, req, cacheUser);
};

export const authenticateUserByToken = async (context: AuthContext, req: OriginRequest, token: string) => {
  const platformUsers = await getEntitiesListFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const hashedToken = await generateTokenHmac(token);
  const user = platformUsers.find((u) => {
    if ('api_tokens' in u && Array.isArray(u.api_tokens)) {
      return u.api_tokens.some((t) => t.hash === hashedToken);
    }
    return false;
  });
  if (user) {
    if (!isUserHasCapability(user, 'APIACCESS_USETOKEN')) {
      throw ForbiddenAccess('You are not allowed to use API Access Tokens');
    }
    // User found by hash, finding the specific token to check expiration
    // Although we found the user, we need to ensure the token hasn't expired
    const userTokens = user.api_tokens || [];
    const matchingToken = userTokens.find((t) => t.hash === hashedToken);
    if (!matchingToken) {
      throw FunctionalError('Cannot identify user with not comparable token');
    }
    // Checking expiration
    if (matchingToken.expires_at) {
      const now = new Date();
      const expiresAt = new Date(matchingToken.expires_at);
      if (now >= expiresAt) {
        throw FunctionalError('Token expired');
      }
    }
    // Update token usage
    await updateTokenUsage(matchingToken);
    return internalAuthenticateUser(context, req, user);
  }
  throw FunctionalError('Cannot identify user with token');
};

export const authenticateUserByUserId = async (context: AuthContext, req: OriginRequest, userId: string) => {
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  if (platformUsers.has(userId)) {
    const user = platformUsers.get(userId)!;
    return internalAuthenticateUser(context, req, user);
  }
  throw FunctionalError('Cannot identify user with id');
};

const internalAuthenticateUser = async (context: AuthContext, req: OriginRequest, user: AuthUser, { localPassword = false }: { localPassword?: boolean } = {}) => {
  let authenticatedUser = user;
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const synchronizedUpsert = req.headers['synchronized-upsert'] === 'true';
  if (synchronizedUpsert && !isBypassUser(authenticatedUser)) {
    throw FunctionalError('Cant use synchronized-upsert header without bypass capability');
  }
  const applicantId = req.headers['opencti-applicant-id'] as string | undefined;
  if (applicantId && isBypassUser(authenticatedUser)) {
    const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
    authenticatedUser = platformUsers.get(applicantId) || INTERNAL_USERS[applicantId];
    if (!authenticatedUser) {
      throw FunctionalError(`Cant impersonate applicant ${applicantId}`);
    }
  }
  // An impersonated applicant never authenticated with its own password
  validateUser(authenticatedUser, settings, { localPassword: localPassword && authenticatedUser === user });
  return userWithOrigin(
    req,
    authenticatedUser,
    { synchronized_upsert: synchronizedUpsert, real_authentication_id: user.id },
  );
};

/**
 * Returns true when a session was opened with the local password of the user.
 * A session without provider is handled as a local one.
 */
export const isLocalPasswordSession = (session: { session_provider?: string } | undefined | null) => {
  return !session?.session_provider || session.session_provider === LOCAL_STRATEGY_IDENTIFIER;
};

/**
 * Password validity to apply for a session user: the one carried by the login until the user is in the
 * cache, then its current one, including a value cleared by a password change (an absent cache field
 * would otherwise keep the one of the login).
 */
export const sessionPasswordValidUntil = (
  sessionUser: { password_valid_until?: Date | null },
  logged: { password_valid_until?: Date | null } | undefined,
) => {
  return logged ? (logged.password_valid_until ?? null) : sessionUser.password_valid_until;
};

/**
 * Returns true when the user must change the password before using the platform.
 * An external user (SSO, LDAP...) only has to change it when it authenticated with its local password.
 * The password of the configuration admin is set by the platform configuration: it never expires.
 *
 * @param {AuthUser} user
 * @param {boolean} [opts.localPassword] - When false, the user authenticated without its local password
 * (other provider, API token). Defaults to true.
 * @returns {boolean}
 */
export const isPasswordExpired = (
  user: Pick<AuthUser, 'password_valid_until' | 'external'> & { id?: string },
  { localPassword = true }: { localPassword?: boolean } = {},
) => {
  if (user.id === OPENCTI_ADMIN_UUID || user.password_valid_until == null) {
    return false;
  }
  if (user.external === true && !localPassword) {
    return false;
  }
  // Use an inclusive comparison: if validity is set to "now", login must be blocked immediately.
  return !utcDate().isBefore(utcDate(user.password_valid_until));
};

/**
 * Validates a user before granting authorization.
 *
 * @param {AuthUser} user
 * @param {Object} settings
 * @param {Object} [opts]
 * @param {boolean} [opts.skipForcePasswordCheck] - When true, skips the password_valid_until expiration check.
 *   Used at session creation so the user can authenticate and be redirected to the password screen.
 * @throws {AuthenticationFailure} if the user has an invalid account status.
 */
const validateUser = (
  user: AuthUser,
  settings: BasicStoreSettings,
  { skipForcePasswordCheck = false, localPassword = true }: { skipForcePasswordCheck?: boolean; localPassword?: boolean } = {},
) => {
  // Check organization consistency
  if (!isBypassUser(user) && settings.platform_organization && user.organizations.length === 0 && !user.user_service_account) {
    throw AuthenticationFailure('You can\'t login without an organization');
  }
  // Validate user's account: an expiration date in the past is refused as expired, whatever its status
  if (!isUserAccountActive(user)) {
    throw AuthenticationFailure(isUserAccountExpired(user) ? ACCOUNT_STATUSES.Expired : ACCOUNT_STATUSES[user.account_status]);
  }
  // Require users with expired password validity to update their password before using the platform.
  // Skipped at session creation so the user can authenticate and be redirected to the change-password screen.
  if (!skipForcePasswordCheck && isPasswordExpired(user, { localPassword })) {
    throw PasswordChangeRequired();
  }
};

export const sessionAuthenticateUser = async (context: AuthContext, req: Express.Request, user: Pick<BasicStoreEntityUser, 'id' | 'internal_id'>, provider: string) => {
  let platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  let logged = platformUsers.get(user.internal_id);
  if (!logged) {
    logApp.warn('[CACHE] Missing user in cache', { user: user.internal_id });
    // Ensure all nodes known about this user
    await notify(BUS_TOPICS[ENTITY_TYPE_USER].ADDED_TOPIC, user, user as AuthUser);
    // Get the user in a refreshed cache
    platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
    logged = platformUsers.get(user.internal_id);
  }
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  // An expired password still opens a session, so that the user can change it: the session is then limited
  // to the password change (see createAuthenticatedContext and checkOTPValidationStatus).
  validateUser(logged!, settings, { skipForcePasswordCheck: true });
  // Any accepted session login (local, LDAP, SSO, certificate or headers) resets the local lockout.
  // With MFA, only a valid MFA code resets it (otpUserLogin)
  if (!logged!.otp_activated) {
    await clearLocalAuthLockout(logged!.user_email);
  }
  const numberOfKilledSessions = await killUserSessionsOverLimit(logged!.id, settings.platform_session_max_concurrent);
  // Regenerate the session id before binding the identity, preventing session fixation.
  // The referer is kept as the auth callback still reads it from the session as a redirect fallback
  const { referer } = req.session!;
  await new Promise<void>((resolve, reject) => {
    req.session!.regenerate((err) => (err ? reject(err) : resolve()));
  });
  if (referer) {
    req.session!.referer = referer;
  }
  const withOrigin = userWithOrigin(req, logged!);
  // Build and save the session
  req.session!.user = { id: user.id, session_creation: now(), otp_validated: false, password_valid_until: logged!.password_valid_until ?? null };
  req.session!.session_provider = provider;
  req.session!.save();
  // Publish the login event
  const userOrigin = withOrigin;
  await publishUserAction({
    user: userOrigin,
    event_type: 'authentication',
    event_access: 'administration',
    event_scope: 'login',
    session_kill: numberOfKilledSessions,
    context_data: { provider },
  });
  return userOrigin;
};

export const JWT_TOKEN_PREFIX = 'ey';
type SessionEndRequest = { sessionID?: string; session?: { user?: unknown; regenerate?: (callback: (err?: unknown) => void) => void } };
type RequestSession = { regenerate: (callback: (err?: unknown) => void) => void };
type SessionAuthRequest = OriginRequest & { session?: RequestSession & { user?: { id: string; session_creation?: string; password_valid_until?: Date | null } } };

// The ended session must not stay on the request: the end of the request would save it again.
// The request gets a new empty session instead, as the rest of the request may still use one: a login
// mutation sent with the cookie of the ended session binds the user to the session of its request.
// req.session.regenerate() is the public API of express-session for this: it deletes the session from the store
// (already done, so a no-op) and gives the request a new one, neither saved nor sent as a cookie unless something
// is put in it (saveUninitialized: false). Without it, or when it fails, the session is only removed from the
// request, as req.session.destroy() does.
const renewRequestSession = async (req: SessionEndRequest) => {
  const { session } = req;
  if (session?.regenerate) {
    try {
      await new Promise<void>((resolve, reject) => {
        session.regenerate!((err) => (err ? reject(err) : resolve()));
      });
      return;
    } catch (err) {
      logApp.warn('Fail to give a new session to a request whose session is over its maximum lifetime', { cause: err });
    }
  }
  delete req.session;
};

// End a session that reached its maximum lifetime (app:session_max_lifetime): the session is deleted,
// so its user must log in again, and the logout is recorded in the activity log.
// Several requests of the same session can reach it at once, possibly on several nodes (a page sends its
// queries in parallel): each one ends the session, but only the one that actually deleted it records the logout.
const endSessionOverMaxLifetime = async (req: SessionEndRequest, user: AuthUser) => {
  const { sessionID } = req;
  let isDeletedByThisRequest = false;
  if (sessionID) {
    try {
      isDeletedByThisRequest = await endSessionByRawId(sessionID);
    } catch (err) {
      logApp.error('Fail to delete a session over its maximum lifetime', { cause: err, user_id: user.id });
    }
  }
  await renewRequestSession(req);
  if (isDeletedByThisRequest) {
    await publishUserAction({
      user,
      event_type: 'authentication',
      event_access: 'administration',
      event_scope: 'logout',
      context_data: { reason: 'max_lifetime' },
    });
  }
};

// A stream is authenticated once, when it opens, then serves events for a long time: the maximum lifetime of
// its session is checked again before each batch of events. Only a stream authenticated by its session is
// concerned: a bearer token is used before the session cookie the request may also carry (as in
// authenticateUserFromRequest), so an unrelated session must not close a stream authenticated by a token.
// When the session is over its maximum lifetime, it is ended and the logout recorded, as for any other request.
// Returns true when the stream must be closed.
export const endStreamSessionOverMaxLifetime = async (context: AuthContext, req: SessionAuthRequest & SessionEndRequest) => {
  const sessionUser = req.session?.user;
  if (!sessionUser || extractTokenFromBearer(req.headers.authorization) || !isSessionOverMaxLifetime(sessionUser)) {
    return false;
  }
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const logged = platformUsers.get(sessionUser.id);
  await endSessionOverMaxLifetime(req, userWithOrigin(req, { ...sessionUser, ...logged }) as AuthUser);
  return true;
};

// Destroys the session in the store and gives the request a new empty one (even when the destroy fails),
// so that the rest of the request, a login for instance, still has a session to work with.
const regenerateRequestSession = async (session: RequestSession) => {
  await new Promise<void>((resolve) => {
    session.regenerate((err) => {
      if (err) {
        logApp.warn('[AUTH] Fail to regenerate the session', { cause: err });
      }
      resolve();
    });
  });
};

// Resolves the platform user bound to an existing session, for the http requests and the websocket subscriptions.
// The session content alone is not an identity (no name, capabilities, groups or markings): it is only completed
// with the user of the users cache. A user missing from the cache of this node may only be late to reach it
// (created or changed on another node): it is then loaded from the database and added to the cache.
// Only a user that no longer exists (deleted, merged, data reset...) ends the session.
export const resolveSessionUser = async <T extends { id: string }>(context: AuthContext, session: RequestSession, sessionUser: T) => {
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const cachedUser = platformUsers.get(sessionUser.id);
  if (cachedUser) {
    return { ...sessionUser, ...cachedUser };
  }
  const storedUser = await internalLoadById<BasicStoreEntityUser>(context, SYSTEM_USER, sessionUser.id, { type: ENTITY_TYPE_USER });
  if (!storedUser) {
    logApp.warn('[AUTH] Session user no longer exists, session destroyed', { user_id: sessionUser.id });
    await regenerateRequestSession(session);
    return undefined;
  }
  logApp.warn('[AUTH] Session user missing from the users cache, adding it', { user_id: sessionUser.id });
  await addCacheForEntity(storedUser);
  const refreshedUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const refreshedUser = refreshedUsers.get(sessionUser.id);
  if (!refreshedUser) {
    // The user exists: the session is kept, the next request tries again
    logApp.warn('[AUTH] Session user cannot be added to the users cache', { user_id: sessionUser.id });
    return undefined;
  }
  return { ...sessionUser, ...refreshedUser };
};
// This method can only be used in createAuthenticatedContext
// If you need to check auth and create context, use directly createAuthenticatedContext method
export const authenticateUserFromRequest = async (context: AuthContext, req: SessionAuthRequest) => {
  // If user not identified, try to extract token from bearer
  const bearerToken = extractTokenFromBearer(req.headers.authorization);
  if (bearerToken) {
    // If bearer is a JWT
    if (bearerToken.startsWith(JWT_TOKEN_PREFIX)) {
      try {
        return await authenticateUserByJWT(context, req, bearerToken);
      } catch (err) {
        logApp.warn('Error resolving user by JWT', { cause: err });
        return undefined;
      }
    }
    // If bearer is a token
    try {
      return await authenticateUserByToken(context, req, bearerToken);
    } catch (err) {
      logApp.warn('Error resolving user by token', buildTokenAuthFailureLogMeta(err, bearerToken, req));
      return undefined;
    }
  }
  const sessionUser = req.session?.user;
  // region If user already have a session
  if (sessionUser) {
    // The maximum lifetime is counted from the login: the activity of the user never extends it
    if (isSessionOverMaxLifetime(sessionUser)) {
      // The user of the session may no longer be in the cache: the logout is recorded with its session identity
      const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
      const logged = platformUsers.get(sessionUser.id);
      await endSessionOverMaxLifetime(req, userWithOrigin(req, { ...sessionUser, ...logged }) as AuthUser);
      return undefined;
    }
    const resolvedUser = await resolveSessionUser(context, req.session!, sessionUser);
    if (!resolvedUser) {
      return undefined;
    }
    // The users cache holds the current expiry: a cleared or renewed date wins over the one kept in the session
    const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
    const logged = platformUsers.get(sessionUser.id);
    return userWithOrigin(req, { ...resolvedUser, password_valid_until: sessionPasswordValidUntil(sessionUser, logged) });
  }
  // endregion
  // region Direct authentication
  // If no bearer specified, try with basic auth
  const basicAuth = await extractUserFromBasicAuth(req.headers.authorization);
  if (basicAuth) {
    try {
      return await authenticateUserByBasicAuth(context, req, basicAuth);
    } catch (err) {
      logApp.warn('Error resolving user by basic auth', { cause: err });
      return undefined;
    }
  }
  // endregion
  // No auth, return undefined
  return undefined;
};

const initAdmin = async (context: AuthContext, email: string, password: string, tokenValue: string) => {
  const isExternallyManaged = isAdminExternallyManaged();
  // An externally managed admin account is locked: its local password is never used, so it is not checked
  if (!isExternallyManaged) {
    const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
    checkAdminPasswordPolicy(context, settings, password.toString());
  }
  let existingAdmin: Pick<BasicStoreEntityUser, 'id' | 'api_tokens'> | undefined = await findById(context, SYSTEM_USER, OPENCTI_ADMIN_UUID);
  if (existingAdmin) {
    // If admin user exists, just patch the fields
    const patch = {
      user_email: normalizeEmail(email),
      password: bcrypt.hashSync(password.toString()),
      account_status: isExternallyManaged ? ACCOUNT_STATUS_LOCKED : ACCOUNT_STATUS_ACTIVE,
      external: true,
    };
    await patchAttribute(context, SYSTEM_USER, existingAdmin.id, ENTITY_TYPE_USER, patch);
  } else {
    // Create user
    const userToCreate = {
      internal_id: OPENCTI_ADMIN_UUID,
      external: true,
      user_email: normalizeEmail(email),
      account_status: isExternallyManaged ? ACCOUNT_STATUS_LOCKED : ACCOUNT_STATUS_ACTIVE,
      name: 'admin',
      firstname: 'Admin',
      lastname: 'OpenCTI',
      description: 'Principal admin account',
      password: password.toString(),
      user_confidence_level: {
        max_confidence: 100,
        overrides: [],
      },
    };
    // The password policy is checked above, following app:admin:secure_by_default
    existingAdmin = await createUser(context, SYSTEM_USER, userToCreate, { skipPasswordPolicy: true });
  }
  // Create base token if needed
  const tokenId = 'base_token_' + OPENCTI_ADMIN_UUID;
  const tokensWithoutBaseOne: Array<Omit<UserApiToken, 'expires_at'> & Partial<Pick<UserApiToken, 'expires_at'>>> = (existingAdmin!.api_tokens ?? []).filter((t) => t.id !== tokenId);
  const now = DateTime.now().toUTC().toString();
  const newToken = {
    id: tokenId,
    name: 'Base token',
    hash: await generateTokenHmac(tokenValue),
    created_at: now,
    masked_token: maskToken(tokenValue),
  };
  tokensWithoutBaseOne.push(newToken);
  const updates = [{ key: apiTokens.name, value: tokensWithoutBaseOne, operation: UPDATE_OPERATION_REPLACE as EditOperation }];
  await updateAttribute(context, SYSTEM_USER, OPENCTI_ADMIN_UUID, ENTITY_TYPE_USER, updates);
};

// Admin user initialization
export const initializeAdminUser = async (context: AuthContext) => {
  const adminEmail = getConfigurationAdminEmail();
  const adminPassword = getConfigurationAdminPassword();
  const adminToken = getConfigurationAdminToken();
  if (isEmptyField(adminEmail) || isEmptyField(adminPassword) || isEmptyField(adminToken)
    || adminPassword === DEFAULT_INVALID_CONF_VALUE || adminToken === DEFAULT_INVALID_CONF_VALUE) {
    throw ConfigurationError('You need to configure the environment vars');
  } else {
    // Check fields
    if (!validator.isEmail(adminEmail)) {
      throw ConfigurationError('Email must be a valid email address');
    }
    if (!validator.isUUID(adminToken)) {
      throw ConfigurationError('Token must be a valid UUID');
    }
    // Initialize the admin account
    await initAdmin(context, adminEmail, adminPassword, adminToken);
    logApp.info('[INIT] admin user initialized');
  }
};

type DashboardHolder = { default_dashboard?: string };
type UserWithDashboardHolders = Pick<BasicStoreEntityUser, 'id'> & { groups?: DashboardHolder[]; organizations?: DashboardHolder[] };

export const findDefaultDashboards = async (context: AuthContext, user: AuthUser, currentUser: UserWithDashboardHolders) => {
  const groupsDashboardIds = (currentUser.groups ?? []).map(({ default_dashboard }) => default_dashboard);
  const orgaDashboardIds = (currentUser.organizations ?? []).map(({ default_dashboard }) => default_dashboard);
  const ids = [...orgaDashboardIds, ...groupsDashboardIds].filter((id): id is string => !!id);
  const dashboards = await internalFindByIds<BasicStoreEntityWorkspace>(context, user, ids, { type: ENTITY_TYPE_WORKSPACE }) as BasicStoreEntityWorkspace[];
  // Sort dashboards the same order as the fetched ids
  return dashboards.sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
};

// region context
export const userCleanContext = async (context: AuthContext, user: AuthUser, userId: string) => {
  await loadUserToUpdateWithAccessCheck(context, user, userId);
  await delEditContext(user, userId);
  return storeLoadById(context, user, userId, ENTITY_TYPE_USER);
};

export const userEditContext = async (context: AuthContext, user: AuthUser, userId: string, input: EditContext) => {
  await loadUserToUpdateWithAccessCheck(context, user, userId);
  await setEditContext(user, userId, input);
  return storeLoadById(context, user, userId, ENTITY_TYPE_USER);
};
// endregion

const buildCompleteUserFromCacheOrDb = async (context: AuthContext, user: AuthUser, userToLoad: Pick<BasicStoreEntityUser, 'id'>, cachedUsers: ReadonlyMap<string, AuthUser>) => {
  const cachedUser = cachedUsers.get(userToLoad.id);
  let completeUser;
  if (cachedUser) {
    // in case we need to resolve user effective confidence level on edit (cache not updated with user edited fields yet)
    // we need groups and capabilities to compute user effective confidence level, which are accurate in cache.
    completeUser = {
      ...userToLoad,
      groups: cachedUser.groups,
      capabilities: cachedUser.capabilities,
    };
  } else { // in case we need to resolve user effective confidence level on creation.
    completeUser = await findById(context, user, userToLoad.id);
  }
  return completeUser;
};

export const batchUserEffectiveConfidenceLevel = async (context: AuthContext, user: AuthUser, batchUsers: BasicStoreEntityUser[]) => {
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const completeUsers = [];
  for (let i = 0; i < batchUsers.length; i += 1) {
    const batchUser = batchUsers[i];
    const completeUser = await buildCompleteUserFromCacheOrDb(context, user, batchUser, platformUsers);
    completeUsers.push(completeUser);
  }
  return completeUsers.map((u) => computeUserEffectiveConfidenceLevel(u));
};

export const getUserEffectiveConfidenceLevel = async (user: Pick<BasicStoreEntityUser, 'id'>, context: AuthContext) => {
  // we load the user from cache to have the complete user with groupos
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const completeUser = await buildCompleteUserFromCacheOrDb(context, context.user!, user, platformUsers);
  return computeUserEffectiveConfidenceLevel(completeUser);
};

// -- Existing Logic --
export const userAlreadyExists = async (context: AuthContext, name: string) => {
  // We use SYSTEM_USER because manage ingestion should be enough to create an ingestion Feed
  const users = await findUserPaginated(context, SYSTEM_USER, {
    first: 1,
    filters: {
      mode: FilterMode.And,
      filters: [
        {
          key: ['name'],
          values: [name],
        },
      ],
      filterGroups: [],
    },
  });
  return users.edges.length > 0;
};

type OnTheFlyInput = { userName: string; serviceAccount: boolean; confidenceLevel: number | null | undefined };
export const createOnTheFlyUser = async (context: AuthContext, user: AuthUser, input: OnTheFlyInput) => {
  const defaultIngestionGroups: BasicGroupEntity[] = await findDefaultIngestionGroups(context, user) as BasicGroupEntity[];
  if (defaultIngestionGroups.length < 1) {
    throw FunctionalError('You have not defined a default group for ingestion users', {});
  }
  const isUserAlreadyExisting = await userAlreadyExists(context, input.userName);
  if (isUserAlreadyExisting) {
    if (input.serviceAccount) {
      throw FunctionalError('This service account already exists. Change the instance name to change the automatically created service account name', { name: input.userName });
    }
    throw FunctionalError('This user already exists. Change the feed\'s name to change the automatically created user\'s name', { name: input.userName });
  }
  const { platform_organization } = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);

  let userInput: UserAddInput = {
    password: uuid(),
    user_email: `automatic+${uuid()}@opencti.invalid`,
    name: input.userName,
    prevent_default_groups: true,
    groups: [defaultIngestionGroups[0].id],
    objectOrganization: platform_organization && !input.serviceAccount ? [platform_organization] : [],
    user_service_account: input.serviceAccount,
  };

  if (input.confidenceLevel) {
    const userConfidence = input.confidenceLevel;
    if (userConfidence < 0 || userConfidence > 100 || !Number.isInteger(userConfidence)) {
      throw ValidationError('The confidence_level should be an integer between 0 and 100', 'confidence_level');
    }
    userInput = { ...userInput, user_confidence_level: { max_confidence: userConfidence, overrides: [] } };
  }
  return await addUser(context, user, userInput);
};

// -- API Token Logic --
export interface GeneratedToken {
  token: string;
  hash: string;
  masked_token: string;
}

// Add token
type TokenAddInput = Omit<UserTokenAddInput, 'duration'> & Partial<Pick<UserTokenAddInput, 'duration'>>;
// The entity a platform-issued token belongs to: never part of a GraphQL input, so no user can tag a token
export interface TokenManagedBy {
  type: string;
  id: string;
}
const addToken = async (
  context: AuthContext,
  user: AuthUser,
  targetUser: AuthUser,
  input: TokenAddInput,
  auditMessage: (token: UserApiToken) => string,
  managedBy?: TokenManagedBy,
) => {
  const { duration, name } = input;
  let expires_at = null;
  if (duration && duration !== TokenDuration.Unlimited) {
    const durationDays: Record<string, number> = {
      [TokenDuration.Days_30]: 30,
      [TokenDuration.Days_60]: 60,
      [TokenDuration.Days_90]: 90,
      [TokenDuration.Days_365]: 365,
    };
    const days = durationDays[duration];
    if (days) {
      expires_at = DateTime.now().plus({ days }).toUTC().toString();
    }
  }
  const generatedToken = await generateSecureToken();
  const { token, hash, masked_token } = generatedToken;
  const tokenId = uuid();
  const now = DateTime.now().toUTC().toString();
  const newToken = {
    id: tokenId,
    name,
    hash,
    created_at: now,
    expires_at,
    masked_token,
    ...(managedBy ? { managed_by_type: managedBy.type, managed_by_id: managedBy.id } : {}),
  };
  const updates = [{ key: apiTokens.name, value: [newToken], operation: UPDATE_OPERATION_ADD as EditOperation }];
  const { element } = await updateAttribute(context, user, targetUser.id, ENTITY_TYPE_USER, updates);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: auditMessage(newToken),
    context_data: {
      id: targetUser.id,
      entity_type: ENTITY_TYPE_USER,
      entity_name: userAuditEntityName(targetUser),
      input: {
        duration: input.duration,
        name: input.name,
        token_id: tokenId,
      },
    },
  });
  // Notify for cache invalidation
  await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, targetUser);
  return {
    token_id: tokenId,
    plaintext_token: token,
    masked_token: masked_token,
    expires_at,
  };
};
export const addUserToken = async (context: AuthContext, user: AuthUser, input: UserTokenAddInput) => {
  return await addToken(context, user, user, input, (token) => `generated a new API token '${token.name}'`);
};
export const addUserTokenByAdmin = async (context: AuthContext, user: AuthUser, userId: string, input: TokenAddInput, managedBy?: TokenManagedBy) => {
  // Load target user
  const userToEdit = await internalLoadById(context, user, userId) as unknown as AuthUser;
  if (!userToEdit) {
    throw FunctionalError('User not found', { userId });
  }
  return await addToken(context, user, userToEdit, input, (token) => `generated a new API token '${token.name}' for user '${userAuditLabel(userToEdit)}'`, managedBy);
};

// Revoke token
const revokeToken = async (context: AuthContext, user: AuthUser, targetUser: AuthUser, tokenId: string, auditMessage: (token: UserApiToken) => string) => {
  const tokens = targetUser.api_tokens || [];
  const tokenToRemove = tokens.find((t) => t.id === tokenId);
  if (!tokenToRemove) {
    // Token may already be removed from storage by an interrupted revocation: re-send the cache invalidation
    await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, targetUser, user);
    throw FunctionalError('Token not found', { tokenId });
  }
  const updates = [{ key: apiTokens.name, value: [tokenToRemove], operation: UPDATE_OPERATION_REMOVE as EditOperation }];
  const { element } = await updateAttribute(context, user, targetUser.id, ENTITY_TYPE_USER, updates);
  try {
    // Notify for cache invalidation
    await notify(BUS_TOPICS[ENTITY_TYPE_USER].EDIT_TOPIC, element, user);
  } finally {
    // The token is already removed from storage: a failed notification must not skip the audit
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'update',
      event_access: 'administration',
      message: auditMessage(tokenToRemove),
      context_data: {
        id: targetUser.id,
        entity_type: ENTITY_TYPE_USER,
        entity_name: userAuditEntityName(targetUser),
        input: {
          token_id: tokenId,
        },
      },
    });
  }
  return tokenId;
};
export const revokeUserToken = async (context: AuthContext, user: AuthUser, tokenId: string) => {
  return await revokeToken(context, user, user, tokenId, (token) => `revoked API token '${token.name}'`);
};
export const revokeUserTokenByAdmin = async (context: AuthContext, user: AuthUser, targetUserId: string, tokenId: string) => {
  const userToEdit = await internalLoadById(context, user, targetUserId) as unknown as AuthUser;
  if (!userToEdit) {
    throw FunctionalError('User not found', { targetUserId });
  }
  return await revokeToken(context, user, userToEdit, tokenId, (token) => `revoked API token '${token.name}' for user '${userAuditLabel(userToEdit)}'`);
};

/**
 * Generate a secure random token.
 * 48 bytes = 384 bits of entropy.
 * Returns the plain token (to be shown once), the hash (to be stored), and a masked version.
 */
export const generateSecureToken = async (): Promise<GeneratedToken> => {
  // 48 bytes -> base64 -> 64 chars
  const random = crypto.randomBytes(48).toString('base64url');
  const token = `flgrn_octi_tkn_${random}`;
  const hash = await generateTokenHmac(token);
  const masked_token = maskToken(token);
  return { token, hash, masked_token };
};

/**
 * Hash a token using hmac algorithm.
 * @param token the token to hash
 */
const hmacDerivation = memoize(async () => {
  const factory = await getPlatformCrypto();
  return factory.deriveHmac(['authentication', 'token'], 1);
});

export const generateTokenHmac = async (token: string): Promise<string> => {
  const { hmac } = await hmacDerivation();
  return hmac(Buffer.from(token));
};
