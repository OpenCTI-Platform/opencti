import { isDeepStrictEqual } from 'node:util';
import * as R from 'ramda';
import type { JSONSchemaType } from 'ajv';
import {
  ABSTRACT_STIX_CORE_OBJECT,
  ABSTRACT_STIX_CYBER_OBSERVABLE,
  ABSTRACT_STIX_DOMAIN_OBJECT,
  ABSTRACT_STIX_RELATIONSHIP,
  INPUT_ASSIGNEE,
  INPUT_CREATED_BY,
  INPUT_KILLCHAIN,
  INPUT_LABELS,
  INPUT_MARKINGS,
  INPUT_PARTICIPANT,
} from '../../../schema/general';
import type { BasicStoreCommon } from '../../../types/store';
import type { AuthUser } from '../../../types/user';
import { STIX_EXT_MITRE, STIX_EXT_OCTI, STIX_EXT_OCTI_SCO } from '../../../types/stix-2-1-extensions';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { createdBy, objectLabel, objectMarking } from '../../../schema/stixRefRelationship';
import { schemaAttributesDefinition } from '../../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../../schema/schema-relationsRef';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../../schema/stixMetaObject';
import { ENTITY_TYPE_CONTAINER_CASE } from '../../case/case-types';
import { ENTITY_TYPE_INDICATOR } from '../../indicator/indicator-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../organization/organization-types';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT } from '../../../schema/stixDomainObject';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../case/case-incident/case-incident-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFI } from '../../case/case-rfi/case-rfi-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../../case/case-rft/case-rft-types';
import { playbookBundleElementsToApply, type PlaybookBundleElementsToApply, type PlaybookComponent } from '../playbook-types';
import { AUTOMATION_MANAGER_USER, executionContext, isUserHasCapability, SETTINGS_SET_ACCESSES } from '../../../utils/access';
import { creators } from '../../../schema/attribute-definition';
import { ForbiddenAccess, FunctionalError } from '../../../config/errors';
import { getParentTypes } from '../../../schema/schemaUtils';
import * as jsonpatch from 'fast-json-patch';
import { isNotEmptyField } from '../../../database/utils';
import { EditOperation } from '../../../generated/graphql';
import { applyOperationFieldPatch, buildPlaybookEventContext, isBundleElementInScope, isBundleElementMatchFilters } from '../playbook-utils';
import { pushAll } from '../../../utils/arrayUtil';
import { logApp } from '../../../config/conf';
import { CUSTOM_FIELD_PREFIX } from '../../customField/custom-field-types';
import { getCustomFieldDefinitionsForEntityType } from '../../customField/custom-field-cache';
import { buildCustomFieldPlaybookOperations } from '../../customField/custom-field-playbook';
import { setWorkflowStatus } from '../../workflow/domain/workflow-domain';

const attributePathMapping: any = {
  [INPUT_MARKINGS]: {
    [ABSTRACT_STIX_CORE_OBJECT]: `/${objectMarking.stixName}`,
    [ABSTRACT_STIX_RELATIONSHIP]: `/${objectMarking.stixName}`,
  },
  [INPUT_LABELS]: {
    [ABSTRACT_STIX_CORE_OBJECT]: `/${objectLabel.stixName}`,
    [ABSTRACT_STIX_RELATIONSHIP]: `/${objectLabel.stixName}`,
  },
  [INPUT_CREATED_BY]: {
    [ABSTRACT_STIX_CORE_OBJECT]: `/${createdBy.stixName}`,
    [ABSTRACT_STIX_RELATIONSHIP]: `/${createdBy.stixName}`,
  },
  [creators.name]: {
    [ABSTRACT_STIX_CORE_OBJECT]: `/extensions/${STIX_EXT_OCTI}/creator_ids`,
    [ABSTRACT_STIX_RELATIONSHIP]: `/extensions/${STIX_EXT_OCTI}/creator_ids`,
  },
  [INPUT_ASSIGNEE]: {
    [ABSTRACT_STIX_DOMAIN_OBJECT]: `/extensions/${STIX_EXT_OCTI}/assignee_ids`,
  },
  [INPUT_PARTICIPANT]: {
    [ABSTRACT_STIX_DOMAIN_OBJECT]: `/extensions/${STIX_EXT_OCTI}/participant_ids`,
  },
  confidence: {
    [ABSTRACT_STIX_DOMAIN_OBJECT]: '/confidence',
    [ABSTRACT_STIX_RELATIONSHIP]: '/confidence',
  },
  x_opencti_score: {
    [ABSTRACT_STIX_DOMAIN_OBJECT]: `/extensions/${STIX_EXT_OCTI}/score`,
    [ENTITY_TYPE_INDICATOR]: `/extensions/${STIX_EXT_OCTI}/score`,
    [ABSTRACT_STIX_CYBER_OBSERVABLE]: `/extensions/${STIX_EXT_OCTI_SCO}/score`,
    [ENTITY_TYPE_IDENTITY_ORGANIZATION]: `/extensions/${STIX_EXT_OCTI}/score`,
  },
  x_opencti_detection: {
    [ENTITY_TYPE_INDICATOR]: `/extensions/${STIX_EXT_OCTI}/detection`,
  },
  x_opencti_workflow_id: {
    [ABSTRACT_STIX_DOMAIN_OBJECT]: `/extensions/${STIX_EXT_OCTI}/workflow_id`,
    [ABSTRACT_STIX_CYBER_OBSERVABLE]: `/extensions/${STIX_EXT_OCTI}/workflow_id`,
    [ABSTRACT_STIX_RELATIONSHIP]: `/extensions/${STIX_EXT_OCTI}/workflow_id`,
  },
  severity: {
    [ENTITY_TYPE_CONTAINER_CASE]: '/severity',
    [ENTITY_TYPE_INCIDENT]: '/severity',
  },
  priority: {
    [ENTITY_TYPE_CONTAINER_CASE]: '/priority',
  },
  indicator_types: {
    [ENTITY_TYPE_INDICATOR]: '/indicator_types',
  },
  report_types: {
    [ENTITY_TYPE_CONTAINER_REPORT]: '/report_types',
  },
  response_types: {
    [ENTITY_TYPE_CONTAINER_CASE_INCIDENT]: '/response_types',
  },
  information_types: {
    [ENTITY_TYPE_CONTAINER_CASE_RFI]: '/information_types',
  },
  takedown_types: {
    [ENTITY_TYPE_CONTAINER_CASE_RFT]: '/takedown_types',
  },
  [INPUT_KILLCHAIN]: {
    [ENTITY_TYPE_INDICATOR]: '/kill_chain_phases',
  },
  x_mitre_platforms: {
    [ENTITY_TYPE_INDICATOR]: `/extensions/${STIX_EXT_MITRE}/platforms`,
  },
};

export interface ManipulateConfiguration {
  actions: {
    op: 'add' | 'replace' | 'remove';
    attribute: string;
    value: UpdateValueConfiguration[];
    // Only for a replace of x_opencti_workflow_id: change the status through the workflow engine
    apply_transition_actions?: boolean;
    // Only for a replace of x_opencti_workflow_id: the entity type whose workflow holds the status, other types are left untouched
    entity_type?: string;
  }[];
  applyToElements: PlaybookBundleElementsToApply;
  applyWithFilters?: string;
}

// The playbook applies a creator as the automation user, so setting one needs the right the toolbar's update action asks for
// (Manage credentials, or bypass); like that action, it can only add or replace the creator. Checked when a configuration is saved.
export const assertCreatorActionsAllowed = (user: AuthUser, configuration: Partial<ManipulateConfiguration>) => {
  const creatorActions = (Array.isArray(configuration.actions) ? configuration.actions : []).filter((action) => action?.attribute === creators.name);
  if (creatorActions.some((action) => action.op !== EditOperation.Add && action.op !== EditOperation.Replace)) {
    throw FunctionalError('The creator can only be added or replaced');
  }
  if (creatorActions.length > 0 && !isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    throw ForbiddenAccess('Setting the creator requires the Manage credentials capability');
  }
};
const PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT_SCHEMA: JSONSchemaType<ManipulateConfiguration> = {
  type: 'object',
  properties: {
    applyToElements: {
      type: 'string',
      default: playbookBundleElementsToApply.onlyMain.value,
      $ref: 'Apply to',
      oneOf: [
        { const: playbookBundleElementsToApply.onlyMain.value, title: playbookBundleElementsToApply.onlyMain.title },
        { const: playbookBundleElementsToApply.allElements.value, title: playbookBundleElementsToApply.allElements.title },
        { const: playbookBundleElementsToApply.allExceptMain.value, title: playbookBundleElementsToApply.allExceptMain.title },
      ],
    },
    applyWithFilters: {
      type: 'string',
      nullable: true,
      default: '',
    },
    actions: {
      type: 'array',
      default: [],
      items: {
        type: 'object',
        properties: {
          op: { type: 'string', enum: ['add', 'replace', 'remove'] },
          attribute: { type: 'string' },
          value: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                label: { type: 'string' },
                value: { type: 'string' },
                patch_value: { type: 'string' },
              },
              required: ['label', 'value', 'patch_value'],
            },
          },
          apply_transition_actions: { type: 'boolean', nullable: true, default: false },
          entity_type: { type: 'string', nullable: true },
        },
        required: ['op', 'attribute', 'value'],
      },
    },
  },
  required: ['actions', 'applyToElements'],
};

interface UpdateValueConfiguration {
  label: string;
  value: string;
  patch_value: string;
}

export const PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT: PlaybookComponent<ManipulateConfiguration> = {
  id: 'PLAYBOOK_UPDATE_KNOWLEDGE_COMPONENT',
  name: 'Manipulate knowledge',
  description: 'Manipulate STIX bundle according to actions',
  icon: 'edit',
  category: 'transform_and_enrich',
  is_entry_point: false,
  is_internal: true,
  ports: [{ id: 'out', type: 'out' }, { id: 'unmodified', type: 'out' }],
  configuration_schema: PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT_SCHEMA,
  schema: async () => PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT_SCHEMA,
  executor: async ({ dataInstanceId, playbookNode, bundle, event }) => {
    const context = executionContext('playbook_components');
    const cacheIds = await getEntitiesMapFromCache(context, AUTOMATION_MANAGER_USER, ENTITY_TYPE_MARKING_DEFINITION);
    const { actions, applyToElements, applyWithFilters } = playbookNode.configuration;
    const eventContext = buildPlaybookEventContext(event);
    const isWorkflowStatusAction = (action: ManipulateConfiguration['actions'][number]) => {
      return action.attribute === 'x_opencti_workflow_id' && action.op === EditOperation.Replace && action.apply_transition_actions === true;
    };
    const workflowStatusActions = actions.filter((action) => isWorkflowStatusAction(action));
    const patchActions = actions.filter((action) => !isWorkflowStatusAction(action));
    // A status belongs to the workflow of one entity type: never set it on an element of another type
    const isActionForElementType = (action: ManipulateConfiguration['actions'][number], elementType: string) => {
      return action.attribute !== 'x_opencti_workflow_id' || !action.entity_type || action.entity_type === elementType;
    };

    // Compute if the attribute is defined as multiple in schema definition
    const isAttributeMultiple = (entityType: string, attribute: string) => {
      const baseAttribute = schemaAttributesDefinition.getAttribute(entityType, attribute);
      if (baseAttribute) return baseAttribute.multiple;
      const relationRef = schemaRelationsRefDefinition.getRelationRef(entityType, attribute);
      if (relationRef) return relationRef.multiple;
      return undefined;
    };
    const getAttributeType = (entityType: string, attribute: string) => {
      const baseAttribute = schemaAttributesDefinition.getAttribute(entityType, attribute);
      return baseAttribute?.type ?? 'string';
    };
    // Compute the access path for the attribute in the static matrix
    const computeAttributePath = (entityType: string, attribute: string) => {
      if (attributePathMapping[attribute]) {
        if (attributePathMapping[attribute][entityType]) {
          return attributePathMapping[attribute][entityType];
        }
        const key = Object.keys(attributePathMapping[attribute]).filter((o) => getParentTypes(entityType).includes(o)).at(0);
        if (key) {
          return attributePathMapping[attribute][key];
        }
      }
      return undefined;
    };
    const convertValue = (attributeType: string, value: any) => {
      if (attributeType === 'numeric') return Number(value);
      if (attributeType === 'boolean') return value.toLowerCase() === 'true';
      return value;
    };

    const customFieldActions = actions.filter((action) => action.attribute.startsWith(CUSTOM_FIELD_PREFIX));

    const patchOperations: jsonpatch.Operation[] = [];
    for (let index = 0; index < bundle.objects.length; index += 1) {
      const element = bundle.objects[index];
      const isMatchingScope = isBundleElementInScope(element, applyToElements, dataInstanceId);
      const isMatchingFilters = await isBundleElementMatchFilters(context, element, applyWithFilters, eventContext);
      if (isMatchingScope && isMatchingFilters) {
        const { type, id } = element.extensions[STIX_EXT_OCTI];
        if (id) {
          for (const workflowStatusAction of workflowStatusActions.filter((action) => isActionForElementType(action, type))) {
            const targetStatusId = R.head(workflowStatusAction.value)?.value;
            if (targetStatusId) {
              try {
                const result = await setWorkflowStatus(context, AUTOMATION_MANAGER_USER, id, targetStatusId, true);
                const attrPath = computeAttributePath(type, workflowStatusAction.attribute);
                if (!result.success) {
                  logApp.warn('[OPENCTI-MODULE][PLAYBOOK] Workflow status not applied', { id, reason: result.reason });
                } else if (result.executionStatus === 'completed' && !result.unchanged && attrPath) {
                  // Keep the bundle aligned with the new status for the next playbook components.
                  // A pending status only changes once its background actions succeed, an unchanged one leaves the bundle as is.
                  patchOperations.push({ op: EditOperation.Replace, path: `/objects/${index}${attrPath}`, value: targetStatusId });
                }
              } catch (error) {
                logApp.error('[OPENCTI-MODULE][PLAYBOOK] Workflow status error, skipping element', { cause: error, id });
              }
            }
          }
        }
        const elementOperations = patchActions
          .filter((action) => isActionForElementType(action, type))
          .map((action) => {
            const attrPath = computeAttributePath(type, action.attribute);
            const multiple = isAttributeMultiple(type, action.attribute);
            const attributeType = getAttributeType(type, action.attribute);
            return ({ action, multiple, attributeType, attrPath, path: `/objects/${index}${attrPath}` });
          })
          // Unrecognized attributes must be filtered
          .filter(({ attrPath, multiple }) => isNotEmptyField(multiple) && isNotEmptyField(attrPath))
          // Map actions to data patches
          .map(({ action, path, multiple, attributeType }) => {
            if (multiple) {
              const currentValues = jsonpatch.getValueByPointer(bundle, path) ?? [];
              // the patch value can be the "label" instead of id (for ex: markings ids / labels ids)
              const actionPatchValues = action.value.map((o) => {
                // If value is an id, must be converted to standard_id has we work on stix bundle
                if (cacheIds.has(o.patch_value)) return (cacheIds.get(o.patch_value) as BasicStoreCommon).standard_id;
                // Else, just return the value
                return convertValue(attributeType, o.patch_value);
              });
              // the value is always the id
              const actionValues = action.value.map((o) => {
                // If value is an id, must be converted to standard_id has we work on stix bundle
                if (cacheIds.has(o.value)) return (cacheIds.get(o.value) as BasicStoreCommon).standard_id;
                // Else, just return the value
                return convertValue(attributeType, o.value);
              });
              if (action.op === EditOperation.Add) {
                return {
                  op: action.op,
                  attribute: action.attribute,
                  value: actionValues,
                  patchOperation: { op: EditOperation.Replace, path, value: R.uniq([...currentValues, ...actionPatchValues]) },
                };
              }
              if (action.op === EditOperation.Replace) {
                return {
                  op: action.op,
                  attribute: action.attribute,
                  value: actionValues,
                  patchOperation: { op: EditOperation.Replace, path, value: actionPatchValues },
                };
              }
              if (action.op === EditOperation.Remove) {
                return {
                  op: action.op,
                  attribute: action.attribute,
                  value: actionValues,
                  patchOperation: { op: EditOperation.Replace, path, value: currentValues.filter((c: any) => !actionPatchValues.includes(c)) },
                };
              }
            }
            const currentPatchValue = R.head(action.value)?.patch_value;
            const currentValue = R.head(action.value)?.value;
            return {
              op: action.op,
              attribute: action.attribute,
              value: currentValue,
              patchOperation: { op: action.op, path, value: convertValue(attributeType, currentPatchValue) },
            };
          });
        // Enlist operations to execute
        if (elementOperations.length > 0) {
          const operationObject = elementOperations
            // The creators are never read from the bundle, only from its operations: an element without an internal id
            // can still be upserted into an existing entity (a reused container), so its creator operations are kept
            .filter((op) => id || op.attribute === creators.name)
            .map((op) => {
              return { key: op.attribute, value: Array.isArray(op.value) ? op.value : [op.value], operation: op.op };
            });
          if (operationObject.length > 0) {
            applyOperationFieldPatch(element, operationObject);
          }
          pushAll(patchOperations, elementOperations.map((e) => e.patchOperation));
        }
        // Custom fields depend on the definitions attached to the element type
        if (customFieldActions.length > 0) {
          const definitions = await getCustomFieldDefinitionsForEntityType(context, AUTOMATION_MANAGER_USER, type);
          const customFieldOperations = buildCustomFieldPlaybookOperations(element, `/objects/${index}`, customFieldActions, definitions);
          if (id && customFieldOperations.upsertOperations.length > 0) {
            applyOperationFieldPatch(element, customFieldOperations.upsertOperations);
          }
          pushAll(patchOperations, customFieldOperations.patchOperations);
        }
      }
    }
    // Apply operations if needed
    if (patchOperations.length > 0) {
      const patchedBundle = jsonpatch.applyPatch(structuredClone(bundle), patchOperations).newDocument;
      if (!isDeepStrictEqual(bundle, patchedBundle)) {
        return { output_port: 'out', bundle: patchedBundle };
      }
    }
    return { output_port: 'unmodified', bundle };
  },
};
