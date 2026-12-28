import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import { StatusScope } from '../../../generated/graphql';
import { ENTITY_TYPE_GROUP } from '../../../schema/internalObject';
import { isInternalId } from '../../../schema/schemaUtils';
import type { AuthContext } from '../../../types/user';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import { type ConfigPresetComputedItem, type ConfigPresetImporter, type ConfigPresetImportPlan, configPresetTargets } from '../import/configPreset-import-types';
import { customizationGroup, matchesListArgs, pageConfigPresetItems, toAppliedItem, toComputedItem } from './common-configPreset-registry';
import { GROUPS_FAMILY_ID } from './groups-configPreset-registry';
import { STATUS_TEMPLATES_FAMILY_ID } from './statusTemplates-configPreset-registry';

export const WORKFLOWS_FAMILY_ID = 'workflows';

const REQUEST_ACCESS_SUFFIX = '.request_access';

// The workflow domain loads the engine and the whole schema: it is loaded on first use, so that importing the registry stays light
const loadWorkflowExport = () => import('../../workflow/workflow-export');
const loadWorkflowImport = () => import('../../workflow/workflow-import');

const workflowItemId = (targetType: string, scope: string) => (scope === StatusScope.RequestAccess ? `${targetType}${REQUEST_ACCESS_SUFFIX}` : targetType);

const workflowLabel = (targetType: string, scope: string) => (scope === StatusScope.RequestAccess ? `${targetType} (request access)` : targetType);

// One item per entity type and scope that has a published workflow; it depends on its status templates and on the groups of its actions
const workflowItems = async (context: AuthContext): Promise<ConfigPresetItemDefinition[]> => {
  const { findPublishedWorkflows, loadWorkflowReferences, exportConfigPresetWorkflow, parseWorkflowContent } = await loadWorkflowExport();
  const { collectWorkflowReferences } = await import('../../workflow/workflow-references');
  const workflows = await findPublishedWorkflows(context);
  const references = workflows.map((workflow) => {
    const definition = parseWorkflowContent(workflow.definition.published_version?.content);
    return definition ? collectWorkflowReferences(definition, isInternalId) : { statusIds: new Set<string>(), otherIds: new Set<string>() };
  });
  const found = await loadWorkflowReferences(context, [...new Set(references.flatMap(({ statusIds, otherIds }) => [...statusIds, ...otherIds]))]);
  return workflows.map((workflow, index) => {
    const { statusIds, otherIds } = references[index];
    const templates = [...statusIds].filter((id) => found[id]).map((id) => ({ type: STATUS_TEMPLATES_FAMILY_ID, id: found[id].standard_id }));
    const groups = [...otherIds].filter((id) => found[id]?.entity_type === ENTITY_TYPE_GROUP).map((id) => ({ type: GROUPS_FAMILY_ID, id: found[id].standard_id }));
    return {
      id: workflowItemId(workflow.targetType, workflow.scope),
      label: workflowLabel(workflow.targetType, workflow.scope),
      translatable: false,
      dependsOn: [...templates, ...groups],
      exporter: async (ctx) => exportConfigPresetWorkflow(ctx, workflow),
    };
  });
};

// The standard ids the earlier items of a dry run create: the bundle id of a status template, a group, a role or a marking is its standard id,
// and a group imported as a copy is written under the standard id of its copy
const plannedIdsOf = (plan: ConfigPresetImportPlan) => new Set([
  ...[...plan.created].map((key) => key.slice(key.indexOf('/') + 1)),
  ...[...configPresetTargets(plan, GROUPS_FAMILY_ID).values()].filter((target): target is string => !!target),
]);

const workflowsImporter: ConfigPresetImporter = {
  compute: async (context, user, item, plan, mode): Promise<ConfigPresetComputedItem> => {
    const { target_type: targetType, scope } = item.configuration;
    const label = { label: typeof targetType === 'string' && typeof scope === 'string' ? workflowLabel(targetType, scope) : item.id, translatable: false };
    if (typeof targetType === 'string' && typeof scope === 'string' && workflowItemId(targetType.trim(), scope) !== item.id) {
      return { ...label, exists: false, conflict: false, status: 'failed', reason: 'The id of the item is not its entity type and scope' };
    }
    const { importConfigPresetWorkflow } = await loadWorkflowImport();
    const options = { mode, dryRun: true, plannedIds: plannedIdsOf(plan), targets: configPresetTargets(plan, GROUPS_FAMILY_ID) };
    return toComputedItem(label, await importConfigPresetWorkflow(context, user, item.configuration, options));
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const { importConfigPresetWorkflow } = await loadWorkflowImport();
    return toAppliedItem(await importConfigPresetWorkflow(context, user, item.configuration, { mode, targets: configPresetTargets(plan, GROUPS_FAMILY_ID) }), computed);
  },
};

// The published workflow of each entity type (and the request access one of the RFI cases). An import overwrites the definition of the type
// and publishes it: a definition that does not validate, or that refers to what the platform does not have, is not imported.
export const workflowsFamily: ConfigPresetFamilyDefinition = {
  id: WORKFLOWS_FAMILY_ID,
  label: 'Workflows',
  description: 'Workflows of the entity types, published on import',
  group: customizationGroup,
  directory: 'customization/workflows',
  importer: workflowsImporter,
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  scopeKey: 'target_type',
  listItems: async (context, _user, args) => {
    const searched = args.search?.trim().toLowerCase();
    const items = (await workflowItems(context)).filter((item) => matchesListArgs(item, args) && (!searched || item.label.toLowerCase().includes(searched)));
    return pageConfigPresetItems(items, args);
  },
  resolveItems: async (context, _user, ids, excludedIds) => {
    return (await workflowItems(context)).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
};
