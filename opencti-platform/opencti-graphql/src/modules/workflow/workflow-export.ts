import { fullEntitiesList, internalFindByIdsMapped, storeLoadById } from '../../database/middleware-loader';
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

// Every published workflow, by entity type then scope
export const findPublishedWorkflows = async (context: AuthContext): Promise<PublishedWorkflow[]> => {
  const entitySettings = await fullEntitiesList<BasicStoreEntityEntitySetting>(bypassDraftContext(context), SYSTEM_USER, [ENTITY_TYPE_ENTITY_SETTING]);
  const workflows: PublishedWorkflow[] = [];
  const sorted = [...entitySettings].sort((a, b) => a.target_type.localeCompare(b.target_type));
  for (const entitySetting of sorted) {
    const scopes = entitySetting.target_type === ENTITY_TYPE_CONTAINER_CASE_RFI ? SCOPES : [StatusScope.Global];
    for (const scope of scopes) {
      const definition = await loadScopedWorkflowDefinition(context, entitySetting, scope);
      if (definition?.published_version?.content) {
        workflows.push({ targetType: entitySetting.target_type, scope, definition });
      }
    }
  }
  return workflows;
};

const referenceLabel = (entity: BasicStoreObject & { name?: string; user_email?: string }) => entity.name ?? entity.user_email ?? entity.standard_id;

// The status templates the published version goes through, by internal id
export const workflowStatusTemplateIds = (workflow: PublishedWorkflow) => {
  const definition = parseWorkflowContent(workflow.definition.published_version?.content);
  return definition ? [...collectWorkflowReferences(definition, isInternalId).statusIds] : [];
};

export const loadWorkflowReferences = async (context: AuthContext, ids: string[]) => {
  if (ids.length === 0) {
    return {} as Record<string, BasicStoreObject & { name?: string; user_email?: string }>;
  }
  return internalFindByIdsMapped<BasicStoreObject & { name?: string; user_email?: string }>(context, SYSTEM_USER, ids, { baseData: true, baseFields: ['name', 'user_email'] });
};

// The published version, its internal ids replaced by standard ids. An id the platform does not find is kept: the import fails on it
export const exportConfigPresetWorkflow = async (context: AuthContext, workflow: PublishedWorkflow) => {
  const { targetType, scope, definition: stored } = workflow;
  const definition = parseWorkflowContent(stored.published_version?.content) as WorkflowDefinitionData;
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
