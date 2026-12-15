import * as R from 'ramda';
import { GraphQLError } from 'graphql';
import { FUNCTIONAL_ERROR, UNSUPPORTED_ERROR, VALIDATION_ERROR } from '../../config/errors';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { isEnterpriseEditionUpToDate } from '../../enterprise-edition/ee';
import { StatusScope } from '../../generated/graphql';
import type { BasicStoreObject } from '../../types/store';
import type { AuthContext, AuthUser } from '../../types/user';
import { SYSTEM_USER } from '../../utils/access';
import { bypassDraftContext } from '../../utils/draftContext';
import type { ConfigImportOptions, ConfigImportResult } from '../configImport/configImport-types';
import { CONFIG_IMPORT_UNCHANGED_REASON, configImportReasonValue, configImportRefusal, configImportValidationReason } from '../configImport/configImport-utils';
import { validateSetting } from '../entitySetting/entitySetting-validators';
import { isInternalId } from '../../schema/schemaUtils';
import {
  assertScopeAllowed,
  findWorkflowNameConflict,
  getWorkflowConfig,
  isWorkflowDefinitionEnterpriseOnly,
  resolveDefinitionEntityName,
  saveAndPublishWorkflowDefinition,
} from './domain/workflow-domain';
import type { WorkflowDefinitionData, WorkflowValidationError } from './types/workflow-types';
import { loadScopedWorkflowDefinition, parseWorkflowContent } from './workflow-export';
import { type WorkflowImportConfiguration, workflowImportSchema } from './workflow-import-schema';
import { collectWorkflowReferences, mapWorkflowReferences } from './workflow-references';
import { validateWorkflowDefinitionData } from './workflow-validation';

export interface WorkflowImportOptions extends ConfigImportOptions {
  // Standard ids an earlier item of the same dry run creates: found, although the platform does not have them yet
  plannedIds?: Set<string>;
  // The standard id an earlier item of the import is written under (a group imported as a copy), null when it is not written
  targets?: Map<string, string | null>;
}

export type WorkflowImportCode = 'invalid' | 'entity_type' | 'missing_references' | 'enterprise_edition' | 'unchanged' | 'name_conflict' | 'validation' | 'publish_refused';

export type WorkflowImportResult = ConfigImportResult<WorkflowImportConfiguration, WorkflowImportCode>;

const refused = configImportRefusal<WorkflowImportConfiguration, WorkflowImportCode>;

const STANDARD_ID_PATTERN = /^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isStandardId = (value: string) => STANDARD_ID_PATTERN.test(value);

const REFUSAL_CODES = [FUNCTIONAL_ERROR, UNSUPPORTED_ERROR, VALIDATION_ERROR];
const isRefusal = (error: unknown): error is GraphQLError => error instanceof GraphQLError && REFUSAL_CODES.includes(error.extensions.code as string);

const validationReason = (errors: WorkflowValidationError[]) => configImportReasonValue(errors.map(({ message }) => message).join(', '));

const ROLLBACK_FAILED_REASON = 'the workflow could not be put back as it was';

const refusalReason = (error: GraphQLError) => {
  const errors = (error.extensions.data as { errors?: WorkflowValidationError[] } | undefined)?.errors;
  const reason = Array.isArray(errors) && errors.length > 0 ? `${error.message}: ${validationReason(errors)}` : configImportReasonValue(error.message);
  return error.extensions.rollbackFailed ? `${reason}; ${ROLLBACK_FAILED_REASON}` : reason;
};

const DRAFT_DROPPED_REASON = 'The unpublished draft of the workflow is replaced, it stays in the history of the versions';

const settingOf = (scope: StatusScope) => (scope === StatusScope.RequestAccess ? 'request_access_workflow' : 'workflow_id');

// The standard ids of the definition replaced by the internal ids of this platform. An internal id is one the exporter did not find: missing here
const resolveReferences = async (context: AuthContext, data: WorkflowImportConfiguration, { plannedIds, targets }: WorkflowImportOptions) => {
  const definition = data.definition as unknown as WorkflowDefinitionData;
  const { statusIds, otherIds } = collectWorkflowReferences(definition, (value) => isStandardId(value) || isInternalId(value));
  const references = [...new Set([...statusIds, ...otherIds])];
  const ids = references.filter(isStandardId);
  const targetOf = (id: string) => (targets?.has(id) ? targets.get(id) ?? null : id);
  const lookupIds = ids.map(targetOf).filter((id): id is string => !!id);
  const found = lookupIds.length > 0
    ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, lookupIds, { baseData: true, mapWithAllIds: true })
    : {};
  const missing: string[] = references.filter((id) => !isStandardId(id));
  const planned: string[] = [];
  const replacements = new Map<string, string>();
  ids.forEach((id) => {
    const target = targetOf(id);
    if (target && found[target]) {
      replacements.set(id, found[target].internal_id);
    } else if (target && plannedIds?.has(target)) {
      planned.push(id);
    } else {
      missing.push(data.references?.[id] ?? id);
    }
  });
  const replace = (id: string) => replacements.get(id) ?? id;
  return { definition: mapWorkflowReferences(definition, replace, replace), missing, planned };
};

const isPlannedStateError = (error: WorkflowValidationError, planned: string[]) => error.type === 'STATE_NOT_FOUND' && !!error.stateId && planned.includes(error.stateId);

const isSameDefinition = (published: string | undefined, definition: WorkflowDefinitionData) => {
  const current = parseWorkflowContent(published);
  return !!current && R.equals(current, JSON.parse(JSON.stringify(definition)));
};

// The one place where a workflow is imported from a configuration bundle. One definition per entity type and scope: an import overwrites it,
// and publishes it. A refusal is a result, not an error; a dry run decides the same result and writes nothing.
// Every reference of the definition is a standard id: one the platform does not have fails the item.
export const importConfigPresetWorkflow = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  options: WorkflowImportOptions,
): Promise<WorkflowImportResult> => {
  const { dryRun = false } = options;
  // A workflow is live: every lookup ignores a draft, as the save and the publish do
  const liveContext = bypassDraftContext(context);
  const liveUser = { ...user, draft_context: undefined };
  const parsed = workflowImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const data = { ...parsed.data, definition: (configuration as WorkflowImportConfiguration).definition };
  const { target_type: targetType, scope } = data;
  try {
    assertScopeAllowed(targetType, scope);
    validateSetting(targetType, settingOf(scope));
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return refused('failed', 'entity_type', 'Workflows cannot be imported for this entity type', false, data);
  }
  const entitySetting = await getWorkflowConfig(liveContext, liveUser, targetType);
  if (!entitySetting) {
    return refused('failed', 'entity_type', 'Workflows cannot be imported for this entity type', false, data);
  }
  const existing = await loadScopedWorkflowDefinition(liveContext, entitySetting, scope);
  const exists = !!existing;
  const { definition, missing, planned } = await resolveReferences(liveContext, data, options);
  if (missing.length > 0) {
    return refused('failed', 'missing_references', configImportReasonValue(`Missing references: ${missing.join(', ')}`), exists, data);
  }
  const name = resolveDefinitionEntityName(targetType, scope, data.name);
  if (existing && existing.name === name && isSameDefinition(existing.published_version?.content, definition)) {
    return refused('skipped', 'unchanged', CONFIG_IMPORT_UNCHANGED_REASON, true, data);
  }
  if (isWorkflowDefinitionEnterpriseOnly(definition) && !(await isEnterpriseEditionUpToDate(liveContext))) {
    return refused('failed', 'enterprise_edition', 'This workflow requires the Enterprise Edition', exists, data);
  }
  const status = exists ? 'overwritten' : 'created';
  if (await findWorkflowNameConflict(liveContext, liveUser, name, existing?.id)) {
    return refused('failed', 'name_conflict', configImportReasonValue(`Another workflow is already named ${name}`), exists, data);
  }
  const content = JSON.stringify({ ...definition, name });
  let errors: WorkflowValidationError[];
  try {
    errors = await validateWorkflowDefinitionData(liveContext, liveUser, content, targetType, existing?.id, scope);
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return refused('failed', 'validation', refusalReason(error), exists, data);
  }
  // What an earlier item creates has no id yet: only the lookup of its status templates waits until it is written
  const blocking = errors.filter((error) => !isPlannedStateError(error, planned));
  if (blocking.length > 0) {
    return refused('failed', 'validation', validationReason(blocking), exists, data);
  }
  const draftDropped = !!existing?.draft_version && existing.draft_version.id !== existing.published_version?.id;
  const imported: WorkflowImportResult = { status, exists, configuration: data, ...(draftDropped ? { reason: DRAFT_DROPPED_REASON } : {}) };
  if (dryRun || planned.length > 0) {
    return imported;
  }
  try {
    await saveAndPublishWorkflowDefinition(liveContext, liveUser, targetType, content, scope);
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return refused('failed', 'publish_refused', refusalReason(error), exists, data);
  }
  return imported;
};
