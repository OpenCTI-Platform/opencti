import * as R from 'ramda';
import { GraphQLError } from 'graphql';
import { FUNCTIONAL_ERROR, UNSUPPORTED_ERROR, VALIDATION_ERROR } from '../../config/errors';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { isEnterpriseEditionUpToDate } from '../../enterprise-edition/ee';
import { StatusScope } from '../../generated/graphql';
import type { BasicStoreObject } from '../../types/store';
import type { AuthContext, AuthUser } from '../../types/user';
import { SYSTEM_USER } from '../../utils/access';
import type { ConfigImportOptions, ConfigImportResult } from '../configImport/configImport-types';
import { CONFIG_IMPORT_UNCHANGED_REASON, configImportReasonValue, configImportRefusal, configImportValidationReason } from '../configImport/configImport-utils';
import { validateSetting } from '../entitySetting/entitySetting-validators';
import {
  assertScopeAllowed,
  deleteWorkflowDefinition,
  getWorkflowConfig,
  isWorkflowDefinitionEnterpriseOnly,
  publishWorkflowDefinition,
  resolveDefinitionEntityName,
  restorePublishedWorkflowDefinition,
  setWorkflowDefinition,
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

export type WorkflowImportCode = 'invalid' | 'entity_type' | 'missing_references' | 'enterprise_edition' | 'unchanged' | 'validation' | 'publish_refused';

export type WorkflowImportResult = ConfigImportResult<WorkflowImportConfiguration, WorkflowImportCode>;

const refused = configImportRefusal<WorkflowImportConfiguration, WorkflowImportCode>;

const STANDARD_ID_PATTERN = /^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isStandardId = (value: string) => STANDARD_ID_PATTERN.test(value);

const REFUSAL_CODES = [FUNCTIONAL_ERROR, UNSUPPORTED_ERROR, VALIDATION_ERROR];
const isRefusal = (error: unknown): error is GraphQLError => error instanceof GraphQLError && REFUSAL_CODES.includes(error.extensions.code as string);

const validationReason = (errors: WorkflowValidationError[]) => configImportReasonValue(errors.map(({ message }) => message).join(', '));

const refusalReason = (error: GraphQLError) => {
  const errors = (error.extensions.data as { errors?: WorkflowValidationError[] } | undefined)?.errors;
  return Array.isArray(errors) && errors.length > 0 ? `${error.message}: ${validationReason(errors)}` : configImportReasonValue(error.message);
};

const settingOf = (scope: StatusScope) => (scope === StatusScope.RequestAccess ? 'request_access_workflow' : 'workflow_id');

// The standard ids of the definition replaced by the internal ids of this platform
const resolveReferences = async (context: AuthContext, data: WorkflowImportConfiguration, { plannedIds, targets }: WorkflowImportOptions) => {
  const definition = data.definition as unknown as WorkflowDefinitionData;
  const { statusIds, otherIds } = collectWorkflowReferences(definition, isStandardId);
  const ids = [...new Set([...statusIds, ...otherIds])];
  const targetOf = (id: string) => (targets?.has(id) ? targets.get(id) ?? null : id);
  const lookupIds = ids.map(targetOf).filter((id): id is string => !!id);
  const found = lookupIds.length > 0
    ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, lookupIds, { baseData: true, mapWithAllIds: true })
    : {};
  const missing: string[] = [];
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

const isSameDefinition = (published: string | undefined, definition: WorkflowDefinitionData) => {
  const current = parseWorkflowContent(published);
  return !!current && R.equals(current, JSON.parse(JSON.stringify(definition)));
};

// Puts the type back as it was when the publication is refused: its earlier draft, its published version, or no workflow
const rollback = async (
  context: AuthContext,
  user: AuthUser,
  targetType: string,
  scope: StatusScope,
  previous: { draft?: string; published: boolean; linked: boolean },
) => {
  if (previous.draft) {
    await setWorkflowDefinition(context, user, targetType, previous.draft, scope);
  } else if (previous.published) {
    await restorePublishedWorkflowDefinition(context, user, targetType, scope);
  } else if (!previous.linked) {
    await deleteWorkflowDefinition(context, user, targetType, scope);
  }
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
  const entitySetting = await getWorkflowConfig(context, user, targetType);
  if (!entitySetting) {
    return refused('failed', 'entity_type', 'Workflows cannot be imported for this entity type', false, data);
  }
  const existing = await loadScopedWorkflowDefinition(context, entitySetting, scope);
  const exists = !!existing;
  const { definition, missing, planned } = await resolveReferences(context, data, options);
  if (missing.length > 0) {
    return refused('failed', 'missing_references', configImportReasonValue(`Missing references: ${missing.join(', ')}`), exists, data);
  }
  if (isWorkflowDefinitionEnterpriseOnly(definition) && !(await isEnterpriseEditionUpToDate(context))) {
    return refused('failed', 'enterprise_edition', 'This workflow requires the Enterprise Edition', exists, data);
  }
  const status = exists ? 'overwritten' : 'created';
  // What an earlier item creates has no id yet: the definition is checked when it is written
  if (planned.length > 0) {
    return { status, exists, configuration: data };
  }
  const name = resolveDefinitionEntityName(targetType, scope, data.name);
  if (existing && existing.name === name && isSameDefinition(existing.published_version?.content, definition)) {
    return refused('skipped', 'unchanged', CONFIG_IMPORT_UNCHANGED_REASON, true, data);
  }
  const content = JSON.stringify({ ...definition, name });
  const errors = await validateWorkflowDefinitionData(context, user, content, targetType, existing?.id, scope);
  if (errors.length > 0) {
    return refused('failed', 'validation', validationReason(errors), exists, data);
  }
  if (dryRun) {
    return { status, exists, configuration: data };
  }
  const { draft_version: draft, published_version: published } = existing ?? {};
  const previous = {
    draft: draft && draft.id !== published?.id ? draft.content : undefined,
    published: !!published,
    linked: exists,
  };
  try {
    await setWorkflowDefinition(context, user, targetType, content, scope);
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return refused('failed', 'publish_refused', refusalReason(error), exists, data);
  }
  try {
    await publishWorkflowDefinition(context, user, targetType, scope);
  } catch (error) {
    if (!isRefusal(error)) throw error;
    await rollback(context, user, targetType, scope, previous);
    return refused('failed', 'publish_refused', refusalReason(error), exists, data);
  }
  return { status, exists, configuration: data };
};
