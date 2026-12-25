import { ABSTRACT_INTERNAL_OBJECT } from './general';
import { schemaTypesDefinition } from './schema-types';
import { ENTITY_TYPE_WORKSPACE } from '../modules/workspace/workspace-types';
import { ENTITY_TYPE_PUBLIC_DASHBOARD } from '../modules/publicDashboard/publicDashboard-types';
import { ENTITY_TYPE_DELETE_OPERATION } from '../modules/deleteOperation/deleteOperation-types';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_EXCLUSION_LIST } from '../modules/exclusionList/exclusionList-types';
import { ENTITY_TYPE_FINTEL_TEMPLATE } from '../modules/fintelTemplate/fintelTemplate-types';
import { ENTITY_TYPE_SAVED_FILTER } from '../modules/savedFilter/savedFilter-types';
import { ENTITY_TYPE_DATATABLE_VIEW } from '../modules/dataTableView/dataTableView-types';
import { ENTITY_TYPE_INGESTION_DEDUPLICATION_RULE } from '../modules/ingestionDeduplication/ingestionDeduplicationRule-types';
import { ENTITY_TYPE_PIR } from '../modules/pir/pir-types';
import { ENTITY_TYPE_HUNT_RUN } from '../modules/hunt/huntRun/huntRun-types';
import { ENTITY_TYPE_FINTEL_DESIGN } from '../modules/fintelDesign/fintelDesign-types';
import { ENTITY_TYPE_EMAIL_TEMPLATE } from '../modules/emailTemplate/emailTemplate-types';
import { ENTITY_TYPE_FORM } from '../modules/form/form-types';
import { ENTITY_TYPE_FEED } from '../modules/dataSharing/feed-types';
import { ENTITY_TYPE_TAXII_COLLECTION } from '../modules/dataSharing/taxiiCollection-types';
import { ENTITY_TYPE_STREAM_COLLECTION } from '../modules/dataSharing/streamCollection-types';
import { ENTITY_TYPE_PLAYBOOK } from '../modules/playbook/playbook-types';
import { ENTITY_TYPE_CUSTOM_VIEW } from '../modules/customView/customView-types';
import { ENTITY_TYPE_WORKFLOW_DEFINITION, ENTITY_TYPE_WORKFLOW_INSTANCE } from '../modules/workflow/types/workflow-types';
import { ENTITY_TYPE_USER } from '../modules/user/user-types';

// Re-exported for backward compatibility (used by migrations)
export { ENTITY_TYPE_FEED } from '../modules/dataSharing/feed-types';
export { ENTITY_TYPE_TAXII_COLLECTION } from '../modules/dataSharing/taxiiCollection-types';
export { ENTITY_TYPE_STREAM_COLLECTION } from '../modules/dataSharing/streamCollection-types';
export { ENTITY_TYPE_USER } from '../modules/user/user-types';

export const ENTITY_TYPE_SETTINGS = 'Settings';
export const ENTITY_TYPE_MIGRATION_STATUS = 'MigrationStatus';
export const ENTITY_TYPE_MIGRATION_REFERENCE = 'MigrationReference';
export const ENTITY_TYPE_RULE_MANAGER = 'RuleManager';
export const ENTITY_TYPE_GROUP = 'Group';
export const ENTITY_TYPE_RULE = 'Rule';
export const ENTITY_TYPE_ROLE = 'Role';
export const ENTITY_TYPE_CAPABILITY = 'Capability';
export const ENTITY_TYPE_CONNECTOR = 'Connector';
export const ENTITY_TYPE_CONNECTOR_MANAGER = 'ConnectorManager';
export const ENTITY_TYPE_HISTORY = 'History';
export const ENTITY_TYPE_PIR_HISTORY = 'PirHistory';
export const ENTITY_TYPE_ACTIVITY = 'Activity';
// The types of the audit logs, in the history index: the knowledge history and the platform activity
export const AUDIT_TYPES = [ENTITY_TYPE_HISTORY, ENTITY_TYPE_ACTIVITY];
/**
 * The three types share one attribute definition, so they carry the same attribution fields.
 * `Activity` holds the audit trail, `History` the object history, `PirHistory` the PIR one.
 */
export const HISTORY_ENTITY_TYPES = [ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY, ENTITY_TYPE_PIR_HISTORY];
export const ENTITY_TYPE_WORK = 'work';
export const ENTITY_TYPE_BACKGROUND_TASK = 'BackgroundTask';
export const ENTITY_TYPE_RETENTION_RULE = 'RetentionRule';
// FIXME: recommend 'Sync' be changed to 'Synchronizer' or vice versa
//  this should be done for consistency across baseline.  GraphQL
//  object is named 'Synchronizer'
export const ENTITY_TYPE_SYNC = 'Sync';
export const ENTITY_TYPE_INTERNAL_FILE = 'InternalFile';
export const ENTITY_TYPE_STATUS_TEMPLATE = 'StatusTemplate';
export const ENTITY_TYPE_STATUS = 'Status';
export const ENTITY_TYPE_THEME = 'Theme';

const DATED_INTERNAL_OBJECTS = [
  ENTITY_TYPE_SETTINGS,
  ENTITY_TYPE_GROUP,
  ENTITY_TYPE_USER,
  ENTITY_TYPE_ROLE,
  ENTITY_TYPE_CAPABILITY,
  ENTITY_TYPE_CONNECTOR,
  ENTITY_TYPE_WORKSPACE,
  ENTITY_TYPE_SYNC,
  ENTITY_TYPE_PUBLIC_DASHBOARD,
  ENTITY_TYPE_DELETE_OPERATION,
  ENTITY_TYPE_DRAFT_WORKSPACE,
  ENTITY_TYPE_EXCLUSION_LIST,
  ENTITY_TYPE_SAVED_FILTER,
  ENTITY_TYPE_DATATABLE_VIEW,
  ENTITY_TYPE_PIR,
  ENTITY_TYPE_FORM,
  ENTITY_TYPE_THEME,
  ENTITY_TYPE_PLAYBOOK,
  ENTITY_TYPE_CUSTOM_VIEW,
  ENTITY_TYPE_WORKFLOW_DEFINITION,
  ENTITY_TYPE_WORKFLOW_INSTANCE,
  ENTITY_TYPE_INGESTION_DEDUPLICATION_RULE,
  ENTITY_TYPE_HUNT_RUN,
];
const INTERNAL_OBJECTS = [
  ENTITY_TYPE_SETTINGS,
  ENTITY_TYPE_TAXII_COLLECTION,
  ENTITY_TYPE_FEED,
  ENTITY_TYPE_STREAM_COLLECTION,
  ENTITY_TYPE_STATUS_TEMPLATE,
  ENTITY_TYPE_STATUS,
  ENTITY_TYPE_BACKGROUND_TASK,
  ENTITY_TYPE_RETENTION_RULE,
  ENTITY_TYPE_SYNC,
  ENTITY_TYPE_MIGRATION_STATUS,
  ENTITY_TYPE_MIGRATION_REFERENCE,
  ENTITY_TYPE_GROUP,
  ENTITY_TYPE_USER,
  ENTITY_TYPE_ROLE,
  ENTITY_TYPE_RULE,
  ENTITY_TYPE_RULE_MANAGER,
  ENTITY_TYPE_CAPABILITY,
  ENTITY_TYPE_CONNECTOR,
  ENTITY_TYPE_CONNECTOR_MANAGER,
  ENTITY_TYPE_WORKSPACE,
  ENTITY_TYPE_PUBLIC_DASHBOARD,
  ENTITY_TYPE_HISTORY,
  ENTITY_TYPE_PIR_HISTORY,
  ENTITY_TYPE_ACTIVITY,
  ENTITY_TYPE_INTERNAL_FILE,
  ENTITY_TYPE_WORK,
  ENTITY_TYPE_DRAFT_WORKSPACE,
  ENTITY_TYPE_EXCLUSION_LIST,
  ENTITY_TYPE_FINTEL_TEMPLATE,
  ENTITY_TYPE_SAVED_FILTER,
  ENTITY_TYPE_DATATABLE_VIEW,
  ENTITY_TYPE_PIR,
  ENTITY_TYPE_FINTEL_DESIGN,
  ENTITY_TYPE_THEME,
  ENTITY_TYPE_EMAIL_TEMPLATE,
  ENTITY_TYPE_FORM,
  ENTITY_TYPE_WORKFLOW_DEFINITION,
  ENTITY_TYPE_WORKFLOW_INSTANCE,
];
const HISTORY_OBJECTS = [
  ENTITY_TYPE_WORK,
  ENTITY_TYPE_HISTORY,
  ENTITY_TYPE_ACTIVITY,
];

export const isInternalObject = (type: string) => schemaTypesDefinition.isTypeIncludedIn(type, ABSTRACT_INTERNAL_OBJECT) || type === ABSTRACT_INTERNAL_OBJECT;
export const isDatedInternalObject = (type: string) => DATED_INTERNAL_OBJECTS.includes(type);
export const isHistoryObject = (type: string) => HISTORY_OBJECTS.includes(type);

schemaTypesDefinition.register(ABSTRACT_INTERNAL_OBJECT, INTERNAL_OBJECTS);
