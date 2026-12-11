import type Express from 'express';
import type { BasicStoreCommon, BasicStoreIdentifier, StoreMarkingDefinition } from './store';
import type { Group } from './group';
import type { ConfidenceLevel } from '../generated/graphql';
import type { TracingContext } from '../utils/access';
import type { BasicStoreEntityOrganization } from '../modules/organization/organization-types';

interface UserRole extends BasicStoreIdentifier {
  name: string;
}

interface UserCapability {
  name: string;
}

interface UserOrigin {
  socket: string;
  name?: string;
  user_id?: string;
  group_ids?: string[];
  organization_ids?: string[];
  applicant_id?: string;
  playbook_id?: string;
  referer?: string;
  synchronized_upsert?: boolean;
  user_metadata?: object;
  call_retry_number?: number;
  // Real credential owner id when authenticatedUser was swapped via opencti-applicant-id impersonation.
  real_authentication_id?: string;
}

interface UserApiToken {
  id: string;
  name: string;
  hash: string;
  created_at: string;
  expires_at: string | null;
  masked_token: string;
  // Set by the platform only, for a token it issues and revokes on behalf of an entity (e.g. a managed connector)
  managed_by_type?: string;
  managed_by_id?: string;
}

interface AuthUser extends BasicStoreIdentifier {
  entity_type: string;
  id: string;
  internal_id: string;
  individual_id: string | undefined;
  name: string;
  user_email: string;
  account_lock_after_date: Date | undefined;
  user_service_account?: boolean;
  origin: Partial<UserOrigin>;
  roles: Array<UserRole>;
  groups: Array<Group>;
  organizations: Array<BasicStoreCommon>;
  administrated_organizations: Array<BasicStoreEntityOrganization>;
  capabilities: Array<UserCapability>;
  capabilitiesInDraft?: Array<UserCapability>;
  allowed_marking: Array<StoreMarkingDefinition>;
  default_marking?: Array<{ entity_type: string; values: Array<StoreMarkingDefinition> }>;
  max_shareable_marking: Array<StoreMarkingDefinition>;
  api_tokens: Array<UserApiToken>;
  account_status: string;
  effective_confidence_level: ConfidenceLevel | null;
  restrict_delete: boolean | null;
  no_creators: boolean | null;
  user_confidence_level: ConfidenceLevel | null;
  personal_notifiers?: Array<string>;
  draft_context?: string | undefined;
  otp_activated?: boolean;
  password_valid_until?: Date | null;
  external?: boolean;
  otp_secret?: string;
  creator_id?: string | string[];
  unsubscribed_news_feed_types?: string[];
}

interface AuthContext {
  otp_mandatory: boolean;
  source: string;
  tracing: TracingContext;
  user: AuthUser | undefined;
  draft_context?: string | undefined;
  workId?: string;
  reportExpectationRequested?: boolean;
  trackWorkTouchedIds?: boolean;
  enrichedEntityId?: string;
  form_submission?: boolean; // the request is the import of a verified Form Intake submission
  real_authentication_id?: string; // owner of the credential when the request impersonates an applicant (worker)
  batch?: Record<string, any>;
  changeDraftContext?: (draftId: string) => void;
  eventId?: string | undefined;
  user_inside_platform_organization: boolean;
  user_otp_validated?: boolean;
  user_with_session?: boolean;
  // The session user must change an expired password: only the operations that let it do so are allowed
  password_change_required?: boolean;
  synchronizedUpsert?: boolean;
  previousStandard?: string;
  req?: Express.Request;
  requestAbortSignal?: AbortSignal;
  blocked_for_lts_validation?: boolean;
}
