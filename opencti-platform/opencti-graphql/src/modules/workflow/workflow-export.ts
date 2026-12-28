import { fullEntitiesList, internalFindByIdsMapped, storeLoadById } from '../../database/middleware-loader';
import { FunctionalError } from '../../config/errors';
import { StatusScope } from '../../generated/graphql';
import { isInternalId } from '../../schema/schemaUtils';
import type { BasicStoreEntity, BasicStoreObject } from '../../types/store';
import type { AuthContext } from '../../types/user';
import { SYSTEM_USER } from '../../utils/access';
import { bypassDraftContext } from '../../utils/draftContext';
import { ENTITY_TYPE_CONTAINER_CASE_RFI } from '../case/case-rfi/case-rfi-types';
import { type BasicStoreEntityEntitySetting, ENTITY_TYPE_ENTITY_SETTING } from '../entitySetting/entitySetting-types';
import { resolveScopedDefinitionId } from './domain/workflow-domain';
import { ENTITY_TYPE_WORKFLOW_DEFINITION, type WorkflowDefinitionData } from './types/workflow-types';
import { collectWorkflowReferences, mapWorkflowReferences } from './workflow-references';

export interface StoredWorkflowDefinition extends BasicStoreEntity {
  name: string;
  published_version?: { id: string; content: string };
  draft_version?: { id: string; content: string };
}

export interface PublishedWorkflow {
  targetType: string;
  scope: StatusScope;
  definition: StoredWorkflowDefinition;
}

const SCOPES = [StatusScope.Global, StatusScope.RequestAccess];

export const parseWorkflowContent = (content: string | undefined): WorkflowDefinitionData | undefined => {
  try {
    const parsed = typeof content === 'string' ? JSON.parse(content) : content;
    if (!parsed || typeof parsed !== 'object') {
      return undefined;
    }
    const { id: _id, name: _name, ...definition } = parsed;
    return definition as WorkflowDefinitionData;
  } catch {
    return undefined;
  }
};

export const loadScopedWorkflowDefinition = async (context: AuthContext, entitySetting: BasicStoreEntityEntitySetting | undefined, scope: StatusScope) => {
  const definitionId = resolveScopedDefinitionId(entitySetting, scope);
  if (!definitionId) {
    return undefined;
  }
  return storeLoadById<StoredWorkflowDefinition>(bypassDraftContext(context), SYSTEM_USER, definitionId, ENTITY_TYPE_WORKFLOW_DEFINITION);
};

// Every published workflow whose content parses, by entity type then scope. The definitions are loaded at once
export const findPublishedWorkflows = async (context: AuthContext): Promise<PublishedWorkflow[]> => {
  const liveContext = bypassDraftContext(context);
  const entitySettings = await fullEntitiesList<BasicStoreEntityEntitySetting>(liveContext, SYSTEM_USER, [ENTITY_TYPE_ENTITY_SETTING]);
  const sorted = [...entitySettings].sort((a, b) => a.target_type.localeCompare(b.target_type));
  const scoped = sorted.flatMap((entitySetting) => {
    const scopes = entitySetting.target_type === ENTITY_TYPE_CONTAINER_CASE_RFI ? SCOPES : [StatusScope.Global];
    return scopes.map((scope) => ({ targetType: entitySetting.target_type, scope, definitionId: resolveScopedDefinitionId(entitySetting, scope) }));
  }).filter((item): item is { targetType: string; scope: StatusScope; definitionId: string } => !!item.definitionId);
  if (scoped.length === 0) {
    return [];
  }
  const ids = [...new Set(scoped.map(({ definitionId }) => definitionId))];
  const definitions = await internalFindByIdsMapped<StoredWorkflowDefinition>(liveContext, SYSTEM_USER, ids, { type: ENTITY_TYPE_WORKFLOW_DEFINITION });
  return scoped.flatMap(({ targetType, scope, definitionId }) => {
    const definition = definitions[definitionId];
    return definition && parseWorkflowContent(definition.published_version?.content) ? [{ targetType, scope, definition }] : [];
  });
};

const referenceLabel = (entity: BasicStoreObject & { name?: string }) => entity.name ?? entity.standard_id;

// The status templates the published version goes through, by internal id
export const workflowStatusTemplateIds = (workflow: PublishedWorkflow) => {
  const definition = parseWorkflowContent(workflow.definition.published_version?.content);
  return definition ? [...collectWorkflowReferences(definition, isInternalId).statusIds] : [];
};

export const loadWorkflowReferences = async (context: AuthContext, ids: string[]) => {
  if (ids.length === 0) {
    return {} as Record<string, BasicStoreObject & { name?: string }>;
  }
  return internalFindByIdsMapped<BasicStoreObject & { name?: string }>(context, SYSTEM_USER, ids, { baseData: true, baseFields: ['name'] });
};

// The published version, its internal ids replaced by standard ids. An id the platform does not find is kept: the import fails on it
export const exportConfigPresetWorkflow = async (context: AuthContext, workflow: PublishedWorkflow) => {
  const { targetType, scope, definition: stored } = workflow;
  const definition = parseWorkflowContent(stored.published_version?.content);
  if (!definition) {
    throw FunctionalError('The published workflow cannot be read', { target_type: targetType, scope });
  }
  const { statusIds, otherIds } = collectWorkflowReferences(definition, isInternalId);
  const found = await loadWorkflowReferences(context, [...new Set([...statusIds, ...otherIds])]);
  const toStandardId = (id: string) => (isInternalId(id) && found[id] ? found[id].standard_id : id);
  const references = Object.fromEntries(Object.values(found).map((entity) => [entity.standard_id, referenceLabel(entity)]));
  return {
    target_type: targetType,
    scope,
    name: stored.name,
    definition: mapWorkflowReferences(definition, toStandardId, toStandardId),
    references,
  };
};
