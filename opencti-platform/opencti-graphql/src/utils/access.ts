import type { Context, Span, Tracer } from '@opentelemetry/api';
import { context as telemetryContext, trace } from '@opentelemetry/api';
import { ATTR_DB_NAMESPACE, ATTR_DB_OPERATION_NAME, SEMATTRS_DB_NAME, SEMATTRS_DB_OPERATION } from '@opentelemetry/semantic-conventions';
import * as R from 'ramda';
import { v4 as uuidv4 } from 'uuid';
import { ACCOUNT_STATUS_ACTIVE, isFeatureEnabled } from '../config/conf';
import { FunctionalError, UnsupportedError } from '../config/errors';
import { telemetry } from '../config/tracing';
import { getEntitiesMapFromCache, getEntityFromCache } from '../database/cache';
import { extractIdsFromStoreObject, isNotEmptyField, READ_INDEX_INTERNAL_RELATIONSHIPS, REDACTED_INFORMATION, RESTRICTED_INFORMATION } from '../database/utils';
import { type Creator, type FilterGroup, FilterMode, FilterOperator, type Participant } from '../generated/graphql';
import type { BasicStoreEntityDraftWorkspace } from '../modules/draftWorkspace/draftWorkspace-types';
import { getDraftContext } from './draftContext';
import { OPENCTI_SYSTEM_UUID } from '../schema/general';
import { ENTITY_TYPE_GROUP, ENTITY_TYPE_SETTINGS, ENTITY_TYPE_USER, isInternalObject } from '../schema/internalObject';
import { RELATION_PARTICIPATE_TO } from '../schema/internalRelationship';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { generateInternalType, getParentTypes } from '../schema/schemaUtils';
import { isBasicObject, isStixObject } from '../schema/stixCoreObject';
import { STIX_ORGANIZATIONS_UNRESTRICTED } from '../schema/stixDomainObject';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../schema/stixMetaObject';
import { RELATION_GRANTED_TO, RELATION_OBJECT_MARKING } from '../schema/stixRefRelationship';
import { isBasicRelationship } from '../schema/stixRelationship';
import type { UpdateEvent } from '../types/event';
import { fullEntitiesList, fullRelationsList, pageEntitiesConnection } from '../database/middleware-loader';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../modules/organization/organization-types';
import { isFilterGroupNotEmpty } from './filtering/filtering-utils';
import type { BasicStoreSettings } from '../types/settings';
import type { StixObject } from '../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../types/stix-2-1-extensions';
import type { BasicConnection, BasicStoreIdentifier, BasicStoreCommon, BasicStoreEntity, BasicStoreRelation } from '../types/store';
import type { AuthContext, AuthUser, UserRole } from '../types/user';
import { ID_SUBFILTER, INSTANCE_REGARDING_OF, RELATION_INFERRED_SUBFILTER, RELATION_TYPE_SUBFILTER } from './filtering/filtering-constants';
import { pushAll } from './arrayUtil';
import { utcDate } from './format';

export const DEFAULT_INVALID_CONF_VALUE = 'ChangeMe';

// Used in publicDashboard-utils.ts to construct a fake user to be able to call private API
export const PUBLIC_DASHBOARD_REFERER = 'public-dashboard';
export const isPublicDashboardUser = (user: AuthUser): boolean => user.origin?.referer === PUBLIC_DASHBOARD_REFERER;

export const MEMBERS_ENTITY_TYPES = [ENTITY_TYPE_USER, ENTITY_TYPE_IDENTITY_ORGANIZATION, ENTITY_TYPE_GROUP];

export const BYPASS = 'BYPASS';
export const KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE = 'KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE';
export const KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS = 'KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS';
export const SETTINGS_SET_ACCESSES = 'SETTINGS_SETACCESSES';
export const SETTINGS_SETPARAMETERS = 'SETTINGS_SETPARAMETERS';
export const SETTINGS_SETMANAGEXTMHUB = 'SETTINGS_SETMANAGEXTMHUB';
export const SETTINGS_SUPPORT = 'SETTINGS_SUPPORT';
export const TAXIIAPI = 'TAXIIAPI';
export const TAXIIAPI_SETCOLLECTIONS = 'TAXIIAPI_SETCOLLECTIONS';
export const INGESTION_SETINGESTIONS = 'INGESTION_SETINGESTIONS';
export const CSVMAPPERS = 'CSVMAPPERS';
export const KNOWLEDGE = 'KNOWLEDGE';
export const KNOWLEDGE_KNPARTICIPATE = 'KNOWLEDGE_KNPARTICIPATE';
export const KNOWLEDGE_KNUPDATE = 'KNOWLEDGE_KNUPDATE';
export const KNOWLEDGE_ORGANIZATION_RESTRICT = 'KNOWLEDGE_KNUPDATE_KNORGARESTRICT';
export const KNOWLEDGE_KNUPDATE_KNDELETE = 'KNOWLEDGE_KNUPDATE_KNDELETE';
export const KNOWLEDGE_KNUPDATE_KNMERGE = 'KNOWLEDGE_KNUPDATE_KNMERGE';
export const KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS = 'KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS';
export const KNOWLEDGE_KNFORMINTAKE = 'KNOWLEDGE_KNFORMINTAKE';
export const KNOWLEDGE_KNUPLOAD = 'KNOWLEDGE_KNUPLOAD';
export const KNOWLEDGE_KNASKIMPORT = 'KNOWLEDGE_KNASKIMPORT';
export const KNOWLEDGE_KNENRICHMENT = 'KNOWLEDGE_KNENRICHMENT';
export const KNOWLEDGE_KNDISSEMINATION = 'KNOWLEDGE_KNDISSEMINATION';
export const KNOWLEDGE_KNHUNT = 'KNOWLEDGE_KNHUNT';
export const KNOWLEDGE_KNHUNT_KNNATIVE = 'KNOWLEDGE_KNHUNT_KNNATIVE';
export const KNOWLEDGE_KNSHAREFILTERS = 'KNOWLEDGE_KNSHAREFILTERS';
export const VIRTUAL_ORGANIZATION_ADMIN = 'VIRTUAL_ORGANIZATION_ADMIN';
export const SETTINGS_SETACCESSES = 'SETTINGS_SETACCESSES';
export const SETTINGS_SETAUTH = 'SETTINGS_SETAUTH';
export const SETTINGS_SECURITYACTIVITY = 'SETTINGS_SECURITYACTIVITY';
export const SETTINGS_SETCUSTOMIZATION = 'SETTINGS_SETCUSTOMIZATION';
export const SETTINGS_SETCUSTOMFIELDS = 'SETTINGS_SETCUSTOMFIELDS';
export const SETTINGS_SETLABELS = 'SETTINGS_SETLABELS';
export const SETTINGS_SETKILLCHAINPHASES = 'SETTINGS_SETKILLCHAINPHASES';
export const PIRAPI = 'PIRAPI';
export const AUTOMATION = 'AUTOMATION';
export const AUTOMATION_AUTMANAGE = 'AUTOMATION_AUTMANAGE';

export const CONTAINER_SHARING_USER_UUID = 'cc3aef5c-6f05-434b-8bdf-8d370046f017';
export const ROLE_DEFAULT = 'Default';
export const ROLE_ADMINISTRATOR = 'Administrator';
const RETENTION_MANAGER_USER_UUID = '82ed2c6c-eb27-498e-b904-4f2abc04e05f';
export const EXPIRATION_MANAGER_USER_UUID = '21763151-f598-4f49-97c5-9051b2d25a5c';
export const RULE_MANAGER_USER_UUID = 'f9d7b43f-b208-4c56-8637-375a1ce84943';
export const AUTOMATION_MANAGER_USER_UUID = 'c49fe040-2dad-412d-af07-ce639204ad55';
export const WORKFLOW_MANAGER_USER_UUID = '0a9592ed-0e00-4585-a4e8-219e33f4db48';
export const DECAY_MANAGER_USER_UUID = '7f176d74-9084-4d23-8138-22ac78549547';
export const GARBAGE_COLLECTION_MANAGER_USER_UUID = 'c30d12be-d5fb-4724-88e7-8a7c9a4516c2';
const TELEMETRY_MANAGER_USER_UUID = 'c30d12be-d5fb-4724-88e7-8a7c9a4516c3';
export const REDACTED_USER_UUID = '31afac4e-6b99-44a0-b91b-e04738d31461';
export const RESTRICTED_USER_UUID = '27d2b0af-4d1e-42ae-a50c-9691bf57f35d';
const PIR_MANAGER_USER_UUID = '1e20b6e5-e0f7-46f2-bacb-c37e4f8707a2';
const HUB_REGISTRATION_MANAGER_USER_UUID = 'e16d7175-17c7-4dae-bd3c-48c939f47dfb';
const DATA_SANITY_MANAGER_USER_UUID = '4a25a566-017d-4455-811e-e8e1b3889390';
const INGESTION_HEALTH_MANAGER_USER_UUID = 'c6efbb70-ae34-4677-8081-736578d87dab';

export enum AccessOperation {
  EDIT = 'edit',
  DELETE = 'delete',
  MANAGE_ACCESS = 'manage-access',
  MANAGE_AUTHORITIES_ACCESS = 'manage-authorities-access',
}

export const MEMBER_ACCESS_ALL = 'ALL';
export const MEMBER_ACCESS_CREATOR = 'CREATOR';
export const MEMBER_ACCESS_RIGHT_ADMIN = 'admin';
export const MEMBER_ACCESS_RIGHT_EDIT = 'edit';
export const MEMBER_ACCESS_RIGHT_USE = 'use';
export const MEMBER_ACCESS_RIGHT_VIEW = 'view';
let MEMBER_ACCESS_RIGHTS = [MEMBER_ACCESS_RIGHT_VIEW, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_ADMIN];
if (isFeatureEnabled('ACCESS_RESTRICTION_CAN_USE')) {
  MEMBER_ACCESS_RIGHTS = [MEMBER_ACCESS_RIGHT_VIEW, MEMBER_ACCESS_RIGHT_USE, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_ADMIN];
}

type ObjectWithCreators = {
  id: string;
  entity_type: string;
  creator_id?: string | string[] | undefined;
};

const administratorRoleId = uuidv4();
export const ADMINISTRATOR_ROLE: UserRole = {
  id: administratorRoleId,
  entity_type: 'Role',
  internal_id: administratorRoleId,
  name: ROLE_ADMINISTRATOR,
};

const defaultRoleId = uuidv4();
export const DEFAULT_ROLE: UserRole = {
  id: defaultRoleId,
  entity_type: 'Role',
  internal_id: defaultRoleId,
  name: ROLE_DEFAULT,
};

export const SYSTEM_USER: AuthUser = {
  entity_type: 'User',
  id: OPENCTI_SYSTEM_UUID,
  internal_id: OPENCTI_SYSTEM_UUID,
  individual_id: undefined,
  name: 'SYSTEM',
  user_email: 'SYSTEM',
  origin: { user_id: OPENCTI_SYSTEM_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  default_marking: [],
  max_shareable_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const CONTAINER_SHARING_USER: AuthUser = {
  entity_type: 'User',
  id: CONTAINER_SHARING_USER_UUID,
  internal_id: CONTAINER_SHARING_USER_UUID,
  individual_id: undefined,
  name: 'CONTAINER SHARING',
  user_email: 'CONTAINER SHARING',
  origin: { user_id: CONTAINER_SHARING_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  default_marking: [],
  max_shareable_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const RETENTION_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: RETENTION_MANAGER_USER_UUID,
  internal_id: RETENTION_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'RETENTION MANAGER',
  user_email: 'RETENTION MANAGER',
  origin: { user_id: RETENTION_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const RULE_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: RULE_MANAGER_USER_UUID,
  internal_id: RULE_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'RULE MANAGER',
  user_email: 'RULE MANAGER',
  origin: { user_id: RULE_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const AUTOMATION_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: AUTOMATION_MANAGER_USER_UUID,
  internal_id: AUTOMATION_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'AUTOMATION MANAGER',
  user_email: 'AUTOMATION MANAGER',
  origin: { user_id: AUTOMATION_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const DECAY_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: DECAY_MANAGER_USER_UUID,
  internal_id: DECAY_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'DECAY MANAGER',
  user_email: 'DECAY MANAGER',
  origin: { user_id: DECAY_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const GARBAGE_COLLECTION_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: GARBAGE_COLLECTION_MANAGER_USER_UUID,
  internal_id: GARBAGE_COLLECTION_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'GARBAGE_COLLECTION MANAGER',
  user_email: 'GARBAGE COLLECTION MANAGER',
  origin: { user_id: GARBAGE_COLLECTION_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const REDACTED_USER: AuthUser = {
  administrated_organizations: [],
  entity_type: 'User',
  id: REDACTED_USER_UUID,
  internal_id: REDACTED_USER_UUID,
  individual_id: undefined,
  name: REDACTED_INFORMATION,
  user_email: REDACTED_INFORMATION,
  origin: { user_id: REDACTED_USER_UUID, socket: 'internal' },
  roles: [],
  groups: [],
  capabilities: [],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  effective_confidence_level: null,
  user_confidence_level: null,
  no_creators: false,
  restrict_delete: false,
};

export const RESTRICTED_USER: AuthUser = {
  administrated_organizations: [],
  entity_type: 'User',
  id: RESTRICTED_USER_UUID,
  internal_id: RESTRICTED_USER_UUID,
  individual_id: undefined,
  name: RESTRICTED_INFORMATION,
  user_email: RESTRICTED_INFORMATION,
  origin: { user_id: RESTRICTED_USER_UUID, socket: 'internal' },
  roles: [],
  groups: [],
  capabilities: [],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  effective_confidence_level: null,
  user_confidence_level: null,
  no_creators: false,
  restrict_delete: false,
};

export const TELEMETRY_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: TELEMETRY_MANAGER_USER_UUID,
  internal_id: TELEMETRY_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'TELEMETRY MANAGER',
  user_email: 'TELEMETRY MANAGER',
  origin: { user_id: TELEMETRY_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const EXPIRATION_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: EXPIRATION_MANAGER_USER_UUID,
  internal_id: EXPIRATION_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'EXPIRATION SCHEDULER',
  user_email: 'EXPIRATION SCHEDULER',
  origin: { user_id: EXPIRATION_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const PIR_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: PIR_MANAGER_USER_UUID,
  internal_id: PIR_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'PIR MANAGER',
  user_email: 'PIR MANAGER',
  origin: { user_id: PIR_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const HUB_REGISTRATION_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: HUB_REGISTRATION_MANAGER_USER_UUID,
  internal_id: HUB_REGISTRATION_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'HUB REGISTRATION MANAGER',
  user_email: 'HUB REGISTRATION MANAGER',
  origin: { user_id: HUB_REGISTRATION_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const DATA_SANITY_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: DATA_SANITY_MANAGER_USER_UUID,
  internal_id: DATA_SANITY_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'DATA SANITY MANAGER',
  user_email: 'DATA SANITY MANAGER',
  origin: { user_id: DATA_SANITY_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  user_confidence_level: {
    max_confidence: 100,
    overrides: [],
  },
  no_creators: false,
  restrict_delete: false,
};

export const INGESTION_HEALTH_MANAGER_USER: AuthUser = {
  entity_type: ENTITY_TYPE_USER,
  id: INGESTION_HEALTH_MANAGER_USER_UUID,
  internal_id: INGESTION_HEALTH_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'INGESTION HEALTH MANAGER',
  user_email: 'INGESTION HEALTH MANAGER',
  origin: { user_id: INGESTION_HEALTH_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: { max_confidence: 100, overrides: [] },
  user_confidence_level: { max_confidence: 100, overrides: [] },
  no_creators: false,
  restrict_delete: false,
};

export const WORKFLOW_MANAGER_USER: AuthUser = {
  entity_type: 'User',
  id: WORKFLOW_MANAGER_USER_UUID,
  internal_id: WORKFLOW_MANAGER_USER_UUID,
  individual_id: undefined,
  name: 'WORKFLOW MANAGER',
  user_email: 'WORKFLOW MANAGER',
  origin: { user_id: WORKFLOW_MANAGER_USER_UUID, socket: 'internal' },
  roles: [ADMINISTRATOR_ROLE],
  groups: [],
  capabilities: [{ name: BYPASS }],
  organizations: [],
  allowed_marking: [],
  max_shareable_marking: [],
  default_marking: [],
  api_tokens: [],
  account_lock_after_date: undefined,
  account_status: ACCOUNT_STATUS_ACTIVE,
  administrated_organizations: [],
  effective_confidence_level: { max_confidence: 100, overrides: [] },
  user_confidence_level: { max_confidence: 100, overrides: [] },
  no_creators: false,
  restrict_delete: false,
};

export interface AuthorizedMember { id: string; access_right: string; groups_restriction_ids?: string[] | null }

export type TracingContext = {
  getCtx: () => Context | undefined;
  getTracer: () => Tracer;
  setCurrentCtx: (span: Span) => void;
};

const createTracingContext = (tracer: Tracer): TracingContext => {
  let ctx: Context | undefined;
  return {
    getCtx: () => ctx,
    getTracer: () => tracer,
    setCurrentCtx: (span: Span) => {
      ctx = trace.setSpan(telemetryContext.active(), span);
    },
  };
};

export const enforceEnableFeatureFlag = (flag: string) => {
  if (!isFeatureEnabled(flag)) {
    throw UnsupportedError('Feature is disabled', { flag });
  }
};

export const executionContext = (source: string, auth?: AuthUser, draftContext?: string): AuthContext => {
  const tracer = trace.getTracer('instrumentation-opencti', '1.0.0');
  const tracing = createTracingContext(tracer);
  return {
    otp_mandatory: false,
    user_inside_platform_organization: false,
    source,
    tracing,
    user: auth ?? undefined,
    draft_context: draftContext ?? undefined,
  };
};

export const INTERNAL_USERS = {
  [SYSTEM_USER.id]: SYSTEM_USER,
  [CONTAINER_SHARING_USER.id]: CONTAINER_SHARING_USER,
  [RETENTION_MANAGER_USER.id]: RETENTION_MANAGER_USER,
  [RULE_MANAGER_USER.id]: RULE_MANAGER_USER,
  [AUTOMATION_MANAGER_USER.id]: AUTOMATION_MANAGER_USER,
  [DECAY_MANAGER_USER.id]: DECAY_MANAGER_USER,
  [EXPIRATION_MANAGER_USER.id]: EXPIRATION_MANAGER_USER,
  [REDACTED_USER.id]: REDACTED_USER,
  [RESTRICTED_USER.id]: RESTRICTED_USER,
  [PIR_MANAGER_USER.id]: PIR_MANAGER_USER,
  [HUB_REGISTRATION_MANAGER_USER.id]: HUB_REGISTRATION_MANAGER_USER,
  [DATA_SANITY_MANAGER_USER.id]: DATA_SANITY_MANAGER_USER,
  [WORKFLOW_MANAGER_USER.id]: WORKFLOW_MANAGER_USER,
  [INGESTION_HEALTH_MANAGER_USER.id]: INGESTION_HEALTH_MANAGER_USER,
};

export const INTERNAL_USERS_WITHOUT_REDACTED = {
  [SYSTEM_USER.id]: SYSTEM_USER,
  [CONTAINER_SHARING_USER.id]: CONTAINER_SHARING_USER,
  [RETENTION_MANAGER_USER.id]: RETENTION_MANAGER_USER,
  [RULE_MANAGER_USER.id]: RULE_MANAGER_USER,
  [AUTOMATION_MANAGER_USER.id]: AUTOMATION_MANAGER_USER,
  [EXPIRATION_MANAGER_USER.id]: EXPIRATION_MANAGER_USER,
  [DECAY_MANAGER_USER.id]: DECAY_MANAGER_USER,
  [PIR_MANAGER_USER.id]: PIR_MANAGER_USER,
  [HUB_REGISTRATION_MANAGER_USER.id]: HUB_REGISTRATION_MANAGER_USER,
  [DATA_SANITY_MANAGER_USER.id]: DATA_SANITY_MANAGER_USER,
  [WORKFLOW_MANAGER_USER.id]: WORKFLOW_MANAGER_USER,
  [INGESTION_HEALTH_MANAGER_USER.id]: INGESTION_HEALTH_MANAGER_USER,
};

export enum OTPValidationStatus {
  VALID,
  AUTHENTICATION_REQUIRED,
  ACTIVATION_REQUIRED,
  VALIDATION_REQUIRED,
  PASSWORD_CHANGE_REQUIRED,
}
// What the user of the context can access: the 2FA step first, then the change of an expired password.
// - allowUnprotectedOTP: the operation is open before the 2FA step (the 2FA operations themselves, logout)
// - allowExpiredPassword: the operation is open to a session that must change its expired password (meEdit, logout)
export const checkOTPValidationStatus = (
  context: AuthContext,
  { allowUnprotectedOTP = false, allowExpiredPassword = false }: { allowUnprotectedOTP?: boolean; allowExpiredPassword?: boolean } = {},
): OTPValidationStatus => {
  // Get user from the session
  const { user, otp_mandatory, user_otp_validated } = context;
  // User must be authenticated.
  if (!user) {
    return OTPValidationStatus.AUTHENTICATION_REQUIRED;
  }
  // 2FA status, computed even when the operation is open before the step, so it is known below
  let otpStatus = OTPValidationStatus.VALID;
  if (otp_mandatory) {
    // by default user_otp_validated is true for direct api usage
    if (!user_otp_validated) {
      // ACTIVATION when OTP is not setup yet, VALIDATION when setup but not validated in session
      otpStatus = user.otp_activated ? OTPValidationStatus.VALIDATION_REQUIRED : OTPValidationStatus.ACTIVATION_REQUIRED;
    }
  } else if (user.otp_activated && !user_otp_validated) {
    // If user self activate OTP, session must be validated
    otpStatus = OTPValidationStatus.VALIDATION_REQUIRED;
  }
  const otpPending = otpStatus !== OTPValidationStatus.VALID;
  if (!allowUnprotectedOTP && otpPending) {
    return otpStatus;
  }
  // The password is changed after the 2FA step: while this step is pending on an unprotected operation, it stays open
  if (context.password_change_required && !allowExpiredPassword && !(allowUnprotectedOTP && otpPending)) {
    return OTPValidationStatus.PASSWORD_CHANGE_REQUIRED;
  }
  return OTPValidationStatus.VALID;
};

export const isInternalUser = (user: AuthUser): boolean => {
  return INTERNAL_USERS[user.id] !== undefined;
};

export const isBypassUser = (user: AuthUser): boolean => {
  return R.find((s) => s.name === BYPASS, user.capabilities || []) !== undefined;
};

export const isServiceAccountUser = (user: AuthUser): boolean => {
  return user.user_service_account === true;
};

export const isUserHasCapability = (user: AuthUser, capability: string, options?: { forceCapabilityInDraft?: boolean }): boolean => {
  const isInDraftContext = !!user.draft_context;
  const isIncludedInCapabilities = (user.capabilities || []).some((s) => capability !== BYPASS && s.name.includes(capability));
  const isIncludedInDraftCapabilities = (user.capabilitiesInDraft || []).some((s) => capability !== BYPASS && s.name.includes(capability));
  const checkCapabilitiesInDraft = !!options?.forceCapabilityInDraft || isInDraftContext;
  return isBypassUser(user) || isIncludedInCapabilities || (checkCapabilitiesInDraft && isIncludedInDraftCapabilities);
};

export const isUserHasCapabilities = (user: AuthUser, capabilities: string[] = [], options?: { forceCapabilityInDraft?: boolean }) => {
  return capabilities.every((capability) => isUserHasCapability(user, capability, options));
};

// Draft capabilities apply when the request runs in a draft, as for the @auth directive, not when the user's stored draft is set
export const isUserHasCapabilityInContext = (context: AuthContext, user: AuthUser, capability: string): boolean => {
  return isUserHasCapability({ ...user, draft_context: getDraftContext(context, user) }, capability);
};

export const isOnlyOrgaAdmin = (user: AuthUser) => {
  return !isUserHasCapability(user, SETTINGS_SET_ACCESSES) && isUserHasCapability(user, VIRTUAL_ORGANIZATION_ADMIN);
};

/**
 * Construct a filter to restrict users visibility
 * In case the user has not set_access capa and is organization administrator, don't check regardingOf filter rights
 */
export const buildUserOrganizationRestrictedFiltersOptions = (user: AuthUser, inputFilters?: FilterGroup | null) => {
  if (!isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    // If user is not a set access administrator, user can only see directly attached organization users
    const organizationIds = user.administrated_organizations.map((organization) => organization.id);
    const filters = buildRegardingOfDirectParticipateToFilters(organizationIds, inputFilters);
    // dont check regardingOf filter id if user is admin of an orga, to avoid regardingOf filter error if the user has not access to his own organization
    const noRegardingOfFilterIdsCheck = isOnlyOrgaAdmin(user) ? true : false;
    return { filters, noRegardingOfFilterIdsCheck };
  }
  return { filters: inputFilters, noRegardingOfFilterIdsCheck: false };
};

// returns all user member access ids : his id, his organizations ids (and parent organizations), his groups ids
export const computeUserMemberAccessIds = (user: AuthUser) => {
  const memberAccessIds = [user.id];
  if (user.organizations) {
    const userOrganizationsIds = user.organizations.map((org) => org.internal_id);
    pushAll(memberAccessIds, userOrganizationsIds);
  }
  if (user.groups) {
    const userGroupsIds = user.groups.map((group) => group.internal_id);
    pushAll(memberAccessIds, userGroupsIds);
  }
  if (user.roles) {
    const userRolesIds = user.roles.map((role) => role.internal_id);
    pushAll(memberAccessIds, userRolesIds);
  }
  return memberAccessIds;
};

// region entity access by user
export const getExplicitUserAccessRight = (user: AuthUser, element: { restricted_members?: AuthorizedMember[]; authorized_authorities?: string[] }) => {
  const userMemberAccessIds = computeUserMemberAccessIds(user);
  const userGroupsIds = user.groups.map((group) => group.internal_id);
  const foundAccessMembers = (element.restricted_members ?? []).filter((u) => (u.id === MEMBER_ACCESS_ALL || userMemberAccessIds.includes(u.id))
    && (!u.groups_restriction_ids || u.groups_restriction_ids.length === 0 || u.groups_restriction_ids.every((g) => userGroupsIds.includes(g))));
  if (!foundAccessMembers.length) { // user has no access
    return null;
  }
  if (foundAccessMembers.some((m) => m.access_right === MEMBER_ACCESS_RIGHT_ADMIN)) {
    return MEMBER_ACCESS_RIGHT_ADMIN;
  }
  if (foundAccessMembers.some((m) => m.access_right === MEMBER_ACCESS_RIGHT_EDIT)) {
    return MEMBER_ACCESS_RIGHT_EDIT;
  }
  if (foundAccessMembers.some((m) => m.access_right === MEMBER_ACCESS_RIGHT_USE)) {
    return MEMBER_ACCESS_RIGHT_USE;
  }
  return MEMBER_ACCESS_RIGHT_VIEW;
};

export const getUserAccessRight = (user: AuthUser, element: { restricted_members?: AuthorizedMember[]; authorized_authorities?: string[] }) => {
  // if user is bypass, user has admin access (needed for data management usage)
  if (isBypassUser(user)) {
    return MEMBER_ACCESS_RIGHT_ADMIN;
  }
  // no restricted user access on element
  if (!element.restricted_members || element.restricted_members.length === 0) {
    return MEMBER_ACCESS_RIGHT_ADMIN;
  }
  // If user have authorities, is an admin
  const userMemberAccessIds = computeUserMemberAccessIds(user);
  if ((element.authorized_authorities ?? []).some((c: string) => userMemberAccessIds.includes(c) || isUserHasCapability(user, c))) {
    return MEMBER_ACCESS_RIGHT_ADMIN;
  }
  // Service accounts respect explicit admin rights; otherwise fallback to "edit" to allow read/write access on restricted elements
  const userAccessRight = getExplicitUserAccessRight(user, element);
  if ((!userAccessRight || userAccessRight != MEMBER_ACCESS_RIGHT_ADMIN) && isServiceAccountUser(user)) {
    return MEMBER_ACCESS_RIGHT_EDIT;
  }

  return userAccessRight;
};

export const hasAuthorizedMemberAccess = (user: AuthUser, element: { restricted_members?: AuthorizedMember[]; authorized_authorities?: string[] }) => {
  const userAccessRight = getUserAccessRight(user, element);
  return !!userAccessRight;
};

export const isUserInAuthorizedMember = (user: AuthUser, element: { restricted_members?: AuthorizedMember[]; authorized_authorities?: string[] }) => {
  const userAccessRight = getExplicitUserAccessRight(user, element);
  return !!userAccessRight;
};

const isEntityOrganizationsAllowed = (
  context: AuthContext,
  entityInternalId: string,
  entityOrganizations: string[],
  user: AuthUser,
  hasPlatformOrg: boolean,
) => {
  // If platform organization is set
  if (hasPlatformOrg) {
    const userOrganizations = user.organizations.map((o) => extractIdsFromStoreObject(o)).flat();

    // If user part of platform organization, is granted by default
    if (context.user_inside_platform_organization) {
      return true;
    }
    // Grant access to the user individual
    if (entityInternalId === user.individual_id) {
      return true;
    }
    // If not, user is by design inside an organization
    // If element has no current sharing organization, it can be accessed (secure by default)
    // If element is shared, user must have a matching sharing organization
    return entityOrganizations.some((r) => userOrganizations.includes(r));
  }
  return true;
};

export const isOrganizationAllowed = (context: AuthContext, element: BasicStoreCommon, user: AuthUser, hasPlatformOrg: boolean) => {
  const elementOrganizations = element[RELATION_GRANTED_TO] ?? [];
  return isEntityOrganizationsAllowed(context, element.internal_id, elementOrganizations, user, hasPlatformOrg);
};

export const isOrganizationUnrestrictedForEntityType = (entityType: string | undefined) => {
  // The type can be missing or unknown for raw stix coming from outside the platform (ex: a location
  // without x_opencti_location_type in a bundle returned by a connector): apply the organization check.
  if (!entityType || !(isBasicObject(entityType) || isBasicRelationship(entityType))) {
    return false;
  }
  const types = [entityType, ...getParentTypes(entityType)];
  if (STIX_ORGANIZATIONS_UNRESTRICTED.some((r) => types.includes(r))) {
    return true;
  }
  return false;
};
/**
 * Organization unrestricted mean that this element is visible whatever the organization the user belongs to.
 * @param element
 */
export const isOrganizationUnrestricted = (element: BasicStoreCommon) => {
  return isOrganizationUnrestrictedForEntityType(element.entity_type);
};

export const isMarkingAllowed = (element: BasicStoreCommon, userAuthorizedMarkings: string[]) => {
  const elementMarkings = element[RELATION_OBJECT_MARKING] ?? [];
  if (elementMarkings.length > 0) {
    return elementMarkings.every((m) => userAuthorizedMarkings.includes(m));
  }
  return true;
};

export const checkUserFilterStoreElements = (
  context: AuthContext,
  user: AuthUser,
  element: BasicStoreCommon,
  authorizedMarkings: string[],
  hasPlatformOrg: boolean,
) => {
  // 1. Check markings
  if (!isMarkingAllowed(element, authorizedMarkings)) {
    return false;
  }
  // 2. check authorized members
  if (!hasAuthorizedMemberAccess(user, element)) {
    return false;
  }
  // 3. Check organizations
  // Allow unrestricted entities
  if (isOrganizationUnrestricted(element)) {
    return true;
  }
  // Check restricted elements
  // either allowed by orga sharing or has authorized members access if restricted_members are defined (bypass orga sharing)
  return isOrganizationAllowed(context, element, user, hasPlatformOrg)
    || (element.restricted_members && element.restricted_members.length > 0 && hasAuthorizedMemberAccess(user, element));
};

export const userFilterStoreElements = async (context: AuthContext, user: AuthUser, elements: Array<BasicStoreCommon>): Promise<BasicStoreCommon[]> => {
  const userFilterStoreElementsFn = async () => {
    // If user have bypass, grant access to all
    if (isBypassUser(user)) {
      return elements;
    }
    // If not filter by the inner markings
    const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);
    const hasPlatformOrg = !!settings.platform_organization;
    const authorizedMarkings = user.allowed_marking.map((a) => a.internal_id);
    return elements.filter((element) => {
      return checkUserFilterStoreElements(context, user, element, authorizedMarkings, hasPlatformOrg);
    });
  };
  return telemetry(context, user, 'FILTERING store filter', {
    [ATTR_DB_NAMESPACE]: 'search_engine',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'search_engine',
    [ATTR_DB_OPERATION_NAME]: 'read',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'read',
  }, userFilterStoreElementsFn);
};

export const isUserCanAccessStoreElement = async (context: AuthContext, user: AuthUser, element: BasicStoreCommon) => {
  const elements = await userFilterStoreElements(context, user, [element]);
  return elements.length === 1;
};

/**
 * Check whether a user can access a STIX element using already-resolved platform settings.
 *
 * This is the synchronous variant intended for batch usage (for example in loops over
 * multiple STIX objects) to avoid refetching settings for each element.
 */
export const checkUserCanAccessStixElement = (context: AuthContext, user: AuthUser, instance: StixObject, hasPlatformOrg: boolean) => {
  // If user have bypass, grant access to all
  if (isBypassUser(user)) {
    return true;
  }
  // 1. Check markings
  const instanceMarkings = instance.object_marking_refs ?? [];
  if (instanceMarkings.length > 0) {
    const userMarkings = (user.allowed_marking || []).map((m) => m.standard_id);
    const isUserHaveAccess = instanceMarkings.every((m) => userMarkings.includes(m));
    if (!isUserHaveAccess) {
      return false;
    }
  }
  const restricted_members = instance.extensions?.[STIX_EXT_OCTI]?.authorized_members ?? [];
  const authorizedMemberAllowed = hasAuthorizedMemberAccess(user, { restricted_members });
  // 2. check authorized members
  if (!authorizedMemberAllowed) {
    return false;
  }
  // 3. Check organizations
  // Allow unrestricted entities
  const entityType = instance.extensions?.[STIX_EXT_OCTI]?.type ?? generateInternalType(instance);
  if (isOrganizationUnrestrictedForEntityType(entityType)) {
    return true;
  }
  // Check restricted elements
  const elementOrganizations = instance.extensions?.[STIX_EXT_OCTI]?.granted_refs ?? [];
  const organizationAllowed = isEntityOrganizationsAllowed(context, instance.id, elementOrganizations, user, hasPlatformOrg);
  // either allowed by organization or authorized members
  return organizationAllowed || (restricted_members.length > 0 && authorizedMemberAllowed);
};

/**
 * Asynchronous convenience wrapper around checkUserCanAccessStixElement.
 *
 * This variant resolves platform settings from cache before
 * delegating to the synchronous checker. Do not pass this async function directly
 * to Array.filter; resolve results first (for example with Promise.all).
 */
export const isUserCanAccessStixElement = async (context: AuthContext, user: AuthUser, instance: StixObject) => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);
  const hasPlatformOrg = !!settings.platform_organization;
  return checkUserCanAccessStixElement(context, user, instance, hasPlatformOrg);
};

const checkUserCanAccessMarkings = async (user: AuthUser, markingIds: string[]) => {
  if (markingIds.length === 0 || isBypassUser(user)) {
    return true;
  }
  const userMarkingIds = (user.allowed_marking || []).map((m) => m.internal_id);
  if (markingIds.every((m) => userMarkingIds.includes(m))) {
    return true;
  }
  return false;
};

export const isUserCanAccessStreamUpdateEvent = async (user: AuthUser, updateEvent: UpdateEvent) => {
  const relatedRestrictions = updateEvent.context.related_restrictions;
  if (!relatedRestrictions) {
    return true;
  }
  const markingsRestrictions = relatedRestrictions.markings ?? [];
  if (markingsRestrictions.length > 0) {
    return checkUserCanAccessMarkings(user, markingsRestrictions);
  }
  return true;
};
// end region

// region member access

// user access methods
export const isDirectAdministrator = (user: AuthUser, element: any) => {
  const elementAccessIds = element.restricted_members
    .filter((u: AuthorizedMember) => u.access_right === MEMBER_ACCESS_RIGHT_ADMIN)
    .map((u: AuthorizedMember) => u.id);
  const userMemberAccessIds = computeUserMemberAccessIds(user);
  return elementAccessIds.some((a: string) => userMemberAccessIds.includes(a));
};

const hasUserAccessToOperation = (
  user: AuthUser,
  element: { restricted_members?: AuthorizedMember[]; authorized_authorities?: string[] },
  operation: AccessOperation,
) => {
  const userAccessRight = getUserAccessRight(user, element);
  if (!userAccessRight) { // user has no access
    return false;
  }
  if (operation === 'edit') {
    return userAccessRight === MEMBER_ACCESS_RIGHT_EDIT || userAccessRight === MEMBER_ACCESS_RIGHT_ADMIN;
  }
  if (operation === 'delete' || operation === 'manage-access') {
    return userAccessRight === MEMBER_ACCESS_RIGHT_ADMIN;
  }
  return true;
};

// Ensure that user can access the element (operation: edit / delete / manage-access)
export const validateUserAccessOperation = (user: AuthUser, element: any, operation: AccessOperation, draft?: BasicStoreEntityDraftWorkspace | null) => {
  // 1. Check draft authorized members permissions
  if (draft && !hasUserAccessToOperation(user, draft, operation)) {
    return false;
  }

  // 2. Internal objects management
  if (isInternalObject(element.entity_type) && isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    return true;
  }

  // 3. Specific STIX object management restrictions
  if (isStixObject(element.entity_type)
    && operation === 'manage-access'
    && !isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS)
  ) {
    return false;
  }

  // 4. General access management restrictions
  if (operation === 'manage-authorities-access'
    && !isUserHasCapability(user, SETTINGS_SET_ACCESSES)
  ) {
    return false;
  }

  // 4.5 DraftWorkspace deletion exception: edit access is enough to delete a draft workspace
  if (element.entity_type === 'DraftWorkspace' && operation === AccessOperation.DELETE) {
    return hasUserAccessToOperation(user, element, AccessOperation.EDIT);
  }

  // 5. Check access to the element (entity, container, etc.)
  return hasUserAccessToOperation(user, element, operation);
};

export const isValidMemberAccessRight = (accessRight: string) => {
  return accessRight && MEMBER_ACCESS_RIGHTS.includes(accessRight);
};

export const controlUserRestrictDeleteAgainstElement = <T extends ObjectWithCreators>(user: AuthUser, existingElement: T, noThrow = false) => {
  const hasCreatorIdAttribute = schemaAttributesDefinition.getAttribute(existingElement.entity_type, 'creator_id');
  if (!hasCreatorIdAttribute) {
    return true; // no creator to check, it's ok
  }
  if (user.restrict_delete && isNotEmptyField(existingElement.creator_id as string[]) && existingElement.creator_id !== user.id && !existingElement.creator_id?.includes(user.id)) {
    if (noThrow) {
      return false;
    }
    throw FunctionalError('Restricted to delete this element (not the technical creator)', { user_id: user.id, element_id: existingElement.id });
  }
  return true;
};

/**
 * Verify that the Entity in Marking is one of user allowed
 * @param context
 * @param user
 * @param markingId
 * @param markingsMap
 */
export const validateMarking = async (context: AuthContext, user: AuthUser, markingId: string, markingsMap?: ReadonlyMap<string, BasicStoreIdentifier | StixObject>) => {
  if (isBypassUser(user)) {
    return;
  }
  const markings = markingsMap ?? await getEntitiesMapFromCache(context, SYSTEM_USER, ENTITY_TYPE_MARKING_DEFINITION);
  const userMarking = (user.allowed_marking || []).map((m) => markings.get(m.internal_id)).filter((m) => isNotEmptyField(m)) as BasicStoreCommon[];
  const userMarkingIds = userMarking.map((marking) => extractIdsFromStoreObject(marking)).flat();
  if (!userMarkingIds.includes(markingId)) {
    throw FunctionalError('User trying to create the data has missing markings', { id: markingId, user_markings: userMarkingIds });
  }
};

type UserAccount = Pick<AuthUser, 'account_status' | 'account_lock_after_date'>;

// Whether the expiration date of the account has passed: the expiration manager only sets the Expired status later
export const isUserAccountExpired = (user: UserAccount): boolean => {
  return !!user.account_lock_after_date && utcDate().isAfter(utcDate(user.account_lock_after_date));
};

// Whether the platform lets the user authenticate: an account neither expired nor with a status other than active
export const isUserAccountActive = (user: UserAccount): boolean => {
  return !isUserAccountExpired(user) && user.account_status === ACCOUNT_STATUS_ACTIVE;
};

export const isUserInPlatformOrganization = (user: AuthUser, settings: BasicStoreSettings) => {
  if (isBypassUser(user)) {
    return true;
  }
  if (user.user_service_account) {
    return true;
  }
  const userOrganizationIds = (user.organizations ?? []).map((organization) => organization.internal_id);
  return settings.platform_organization ? userOrganizationIds.includes(settings.platform_organization) : true;
};

export type ParticipantWithOrgIds = Participant & Creator & {
  representative?: {
    main: string;
    secondary: string;
  };
  [RELATION_PARTICIPATE_TO]?: string[];
  user_service_account?: boolean;
};

export enum FilterMembersMode {
  RESTRICT = 'restrict', // remove restricted users
  EXCLUDE = 'exclude', // replace restricted users by a user named 'RESTRICTED'
}

/**
 * Post-Filter a list of users by applying organization restriction on users visibility
 */
export const filterMembersUsersWithUsersOrgs = async (
  context: AuthContext,
  user: AuthUser,
  members: ParticipantWithOrgIds[],
  filterMode = FilterMembersMode.RESTRICT,
): Promise<ParticipantWithOrgIds[]> => {
  const userCanViewAllUsers = [SETTINGS_SET_ACCESSES, AUTOMATION_AUTMANAGE, SETTINGS_SETCUSTOMIZATION].some((capa) => isUserHasCapability(user, capa));
  const platformSettings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);

  // case 1. no orga restriction on user visibility
  if (userCanViewAllUsers || (!platformSettings.platform_organization && platformSettings.view_all_users)) {
    return members;
  }

  // case 2. apply orga restriction on users
  // fetch organizations directly linked to the user
  const userDirectOrganizations = await pageEntitiesConnection(
    context,
    SYSTEM_USER, // we need to fetch all the organizations directly linked to the user, even if the user has not the right to see them
    [ENTITY_TYPE_IDENTITY_ORGANIZATION],
    { filters: buildRegardingOfDirectParticipateToFilters([user.id]) },
  );
  const userDirectOrganizationsIds = userDirectOrganizations.edges.map((n) => n.node.id);

  const resultMembers = [];
  for (let i = 0; i < members.length; i += 1) {
    const member = members[i];
    if (member.id === user.id || INTERNAL_USERS[member.id] || member.user_service_account) {
      resultMembers.push(member);
    } else {
      // fetch organizations directly linked to the member
      const memberDirectOrganizations = await pageEntitiesConnection(
        context,
        SYSTEM_USER, // we use SYSTEM_USER here to be able to use the regardingOf filter with organization the current user has not necessarily access to
        [ENTITY_TYPE_IDENTITY_ORGANIZATION],
        { filters: buildRegardingOfDirectParticipateToFilters([member.id]) },
      );
      const memberOrgIds = memberDirectOrganizations.edges.map((n) => n.node.id) ?? [];
      const noOrg = memberOrgIds.length === 0; // if user has no direct organization, he has no direct inferred organization either, so no organizations at all
      const sameOrg = memberOrgIds.some((id) => userDirectOrganizationsIds.includes(id));
      if (sameOrg || noOrg) {
        resultMembers.push(member);
      } else {
        if (filterMode === FilterMembersMode.RESTRICT) {
          const restrictedMember = {
            ...member,
            name: RESTRICTED_USER.name,
            user_email: RESTRICTED_USER.user_email,
            representative: {
              main: RESTRICTED_USER.name,
              secondary: RESTRICTED_USER.name,
            },
          };
          resultMembers.push(restrictedMember);
        }
      }
    }
  }
  return resultMembers;
};

interface ListArgs {
  filters?: FilterGroup;
  entityTypes?: string[] | null;
  [key: string]: any;
}

export const buildRegardingOfDirectParticipateToFilters = (ids: string[], filters?: FilterGroup | null) => {
  return {
    mode: FilterMode.And,
    filters: [
      {
        key: [INSTANCE_REGARDING_OF],
        operator: FilterOperator.Eq,
        values: [
          {
            key: RELATION_TYPE_SUBFILTER,
            values: [RELATION_PARTICIPATE_TO],
          },
          {
            key: ID_SUBFILTER,
            values: ids,
          },
          {
            key: RELATION_INFERRED_SUBFILTER,
            values: ['false'],
          },
        ],
      },
    ],
    filterGroups: filters && isFilterGroupNotEmpty(filters) ? [filters] : [],
  };
};

export const findMembersPaginatedWithOrgaRestriction = async (
  context: AuthContext,
  user: AuthUser,
  args: ListArgs = {},
): Promise<BasicConnection<BasicStoreEntity>> => {
  return fetchMembersWithOrgaRestriction(context, user, args, true) as Promise<BasicConnection<BasicStoreEntity>>;
};

export const findAllMembersWithOrgaRestriction = async (
  context: AuthContext,
  user: AuthUser,
  args: ListArgs = {},
): Promise<BasicStoreEntity[]> => {
  return fetchMembersWithOrgaRestriction(context, user, args) as Promise<BasicStoreEntity[]>;
};

/**
 * Fetch members (users, groups and organizations) by applying users visibility restrictions according to their organizations if needed
 * Don't use this function directly !!
 * Use a typed version of this function: findMembersPaginatedWithOrgaRestriction or findAllMembersWithOrgaRestriction
 */
const fetchMembersWithOrgaRestriction = async (
  context: AuthContext,
  user: AuthUser,
  args: ListArgs = {},
  isResultConnection = false,
) => {
  const membersFetchFunction = isResultConnection ? pageEntitiesConnection : fullEntitiesList;
  const { entityTypes = null, filters = undefined } = args;
  if (entityTypes && entityTypes.some((t) => !MEMBERS_ENTITY_TYPES.includes(t))) {
    throw FunctionalError('Members types can only be User, Organization and Group', { entityTypes });
  }
  const types = entityTypes || MEMBERS_ENTITY_TYPES;
  if (types.includes(ENTITY_TYPE_USER)) { // case 1. add organization restriction for users if necessary
    const userCanViewAllUsers = [SETTINGS_SET_ACCESSES, AUTOMATION_AUTMANAGE, SETTINGS_SETCUSTOMIZATION].some((capa) => isUserHasCapability(user, capa));
    const platformSettings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);

    // case 1.1. no orga restriction on user visibility
    if (userCanViewAllUsers || (!platformSettings.platform_organization && platformSettings.view_all_users)) {
      return membersFetchFunction(context, user, types, args);
    }

    // case 1.2. add orga restriction on user visibility
    // fetch organizations directly linked to the user to construct the filter
    const userDirectOrganizationRelations = await fullRelationsList<BasicStoreRelation>(
      context,
      SYSTEM_USER, // we need to fetch all the organizations directly linked to the user, even if the user has not the right to see them
      [RELATION_PARTICIPATE_TO],
      {
        fromId: user.id,
        indices: [READ_INDEX_INTERNAL_RELATIONSHIPS], // we only fetch direct (no inferred) internal relationships
      },
    );
    const userDirectOrganizationsIds = userDirectOrganizationRelations.map((n) => n.toId);
    // construct the filter for the users that are in the user direct organizations
    const usersWithinUserOrgaFilters = userDirectOrganizationsIds.length > 0
      ? buildRegardingOfDirectParticipateToFilters(userDirectOrganizationsIds).filters
      : [];

    // construct the filter on users
    // the users that are visible:
    // users in no organizations
    // OR users with user_service_account=true
    // OR users that directly participate in an organization the user also participates directly to
    const usersFilterGroup = {
      mode: FilterMode.And,
      filters: [
        { key: ['entity_type'], values: [ENTITY_TYPE_USER] },
      ],
      filterGroups: [{
        mode: FilterMode.Or,
        filters: [
          { key: [RELATION_PARTICIPATE_TO], values: [], operator: FilterOperator.Nil },
          { key: ['user_service_account'], values: ['true'] },
          ...usersWithinUserOrgaFilters,
        ],
        filterGroups: [],
      }],
    };

    // eventually add groups and organizations entity types
    const typesWithoutUser = types.filter((t) => t !== ENTITY_TYPE_USER);
    const membersFilterGroup = typesWithoutUser.length > 0
      ? {
          mode: FilterMode.Or,
          filters: [
            { key: ['entity_type'], values: typesWithoutUser },
          ],
          filterGroups: [usersFilterGroup],
        }
      : usersFilterGroup;

    // eventually add input filters
    const finalFilterGroup = filters
      ? {
          mode: FilterMode.And,
          filters: [],
          filterGroups: [membersFilterGroup, filters],
        }
      : membersFilterGroup;

    // list the members
    return membersFetchFunction(
      context,
      user,
      types,
      {
        ...args,
        filters: finalFilterGroup,
        noRegardingOfFilterIdsCheck: true, // don't check regardingOf filter ids to avoid error if a user has not access to an orga id of the filter values
      },
    );
  } else { // case 2. no users to fetch, so no special restriction on user visibility
    return membersFetchFunction(context, user, types, args);
  }
};

export const CAPABILITIES_IN_DRAFT_NAMES = [
  KNOWLEDGE,
  KNOWLEDGE_KNPARTICIPATE,
  KNOWLEDGE_KNUPDATE,
  KNOWLEDGE_KNUPDATE_KNDELETE,
  KNOWLEDGE_KNUPDATE_KNMERGE,
  KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE,
  KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS,
  KNOWLEDGE_ORGANIZATION_RESTRICT,
  KNOWLEDGE_KNFORMINTAKE,
  KNOWLEDGE_KNUPLOAD,
  KNOWLEDGE_KNASKIMPORT,
  KNOWLEDGE_KNENRICHMENT,
  SETTINGS_SETLABELS,
];
