import * as R from 'ramda';
import semver from 'semver';
import { isEmptyField } from '../../database/utils';
import { AUTOMATION_MANAGER_USER, executionContext, isInternalUser, SYSTEM_USER } from '../../utils/access';
import { getEntitiesListFromCache } from '../../database/cache';
import type { AuthContext, AuthUser } from '../../types/user';
import { ENTITY_TYPE_USER } from '../../schema/internalObject';
import type { StixBundle, StixObject } from '../../types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import { FunctionalError } from '../../config/errors';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
import type { FilterGroup, PlaybookAddNodeInput } from '../../generated/graphql';
import { PLAYBOOK_INTERNAL_DATA_CRON } from './playbook-components';
import { elFindByIds } from '../../database/engine';
import { checkApiFilterGroup, checkApiFilterGroupString, checkAndConvertFilters, type FiltersIdsFinder } from '../../utils/filtering/filtering-utils';
import { isStixMatchFilterGroup, validateFilterGroupForStixMatch } from '../../utils/filtering/filtering-stix/stix-filtering';
import type { FilterEventContext } from '../../utils/filtering/boolean-logic-engine';
import {
  playbookBundleElementsToApply,
  type ComponentDefinition,
  type LinkDefinition,
  type NodeDefinition,
  type PlaybookBundleElementsToApply,
  type PlaybookComponent,
} from './playbook-types';
import { logApp } from '../../config/conf';
import { pushAll } from '../../utils/arrayUtil';
import { buildFilterEventContext, StreamDataEventTypeEnum } from '../../manager/playbookManager/playbookManagerUtils';
import type { StreamDataEvent, UpdateEvent } from '../../types/event';
import { PLAYBOOK_ACCESS_RESTRICTIONS_COMPONENT } from './components/access-restrictions-component';
import { PLAYBOOK_CONTAINER_WRAPPER_COMPONENT } from './components/container-wrapper-component';
import { PLAYBOOK_CREATE_INDICATOR_COMPONENT } from './components/create-indicator-component';
import { PLAYBOOK_CREATE_OBSERVABLE_COMPONENT } from './components/create-observable-component';
import { PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT } from './components/manipulate-knowledge-component';
import { PLAYBOOK_REMOVE_ACCESS_RESTRICTIONS_COMPONENT } from './components/remove-access-restrictions-component';
import { PLAYBOOK_SECURITY_COVERAGE_COMPONENT } from './components/security-coverage-component';
import { PLAYBOOK_SHARING_COMPONENT } from './components/sharing-component';
import { PLAYBOOK_UNSHARING_COMPONENT } from './components/unsharing-component';

export const extractBundleBaseElement = (instanceId: string, bundle: StixBundle): StixObject => {
  const baseData = bundle.objects.find((o) => o.id === instanceId);
  if (!baseData) throw FunctionalError('Playbook base element no longer accessible');
  return baseData;
};

/**
 * Rebuild the has_changed/not_has_changed evaluation context from the original stream event.
 * Needed because that context is not carried by the STIX bundle itself as it flows through playbook nodes.
 */
export const buildPlaybookEventContext = (event?: StreamDataEvent): FilterEventContext | undefined => {
  if (!event) return undefined;
  if (event.type === StreamDataEventTypeEnum.UPDATE) return buildFilterEventContext(event as UpdateEvent);
  if (event.type === StreamDataEventTypeEnum.CREATE) return { changedAttributes: [], isCreation: true };
  return undefined;
};

export const isBundleElementInScope = (
  bundleElement: StixObject,
  applyToElements: PlaybookBundleElementsToApply,
  mainElementId: string,
): boolean => {
  const all = applyToElements === playbookBundleElementsToApply.allElements.value;
  const onlyMain = applyToElements === playbookBundleElementsToApply.onlyMain.value && bundleElement.id === mainElementId;
  const exceptMain = applyToElements === playbookBundleElementsToApply.allExceptMain.value && bundleElement.id !== mainElementId;
  return all || onlyMain || exceptMain;
};

/**
 * Check if a STIX element is matching filters.
 * If no filters, return true.
 *
 * @param context
 * @param bundleElement STIX element to verify.
 * @param filters Filters to apply.
 * @returns True if matching filters.
 */
export const isBundleElementMatchFilters = async (
  context: AuthContext,
  bundleElement: StixObject,
  filters: string | undefined,
  eventContext?: FilterEventContext,
): Promise<boolean> => {
  if (!filters || isEmptyField(filters)) return true;
  const jsonFilters = JSON.parse(filters);
  return isStixMatchFilterGroup(
    context,
    SYSTEM_USER,
    bundleElement,
    jsonFilters,
    eventContext,
  );
};

/**
 * Filter an array of STIX elements.
 * Return the same array if no filters given.
 *
 * @param context
 * @param bundleElements Array of STIX elements to filter.
 * @param filters Filters to apply.
 * @returns Array of matching elements.
 */
export const filterBundleElements = async (
  context: AuthContext,
  bundleElements: StixObject[],
  filters: string | undefined,
): Promise<StixObject[]> => {
  if (!filters || isEmptyField(filters)) return bundleElements;
  const jsonFilters = JSON.parse(filters);
  const filterResults = await Promise.all(
    bundleElements.map((element) => isStixMatchFilterGroup(
      context,
      SYSTEM_USER,
      element,
      jsonFilters,
    )),
  );
  return bundleElements.filter((_, i) => filterResults[i]);
};

/**
 * Returns the list of all users authorized based on given members array.
 *
 * @param members Array of members.
 * @param baseData Data from event.
 * @param bundle Stix bundle transiting through playbook components.
 * @returns List of users.
 */
export const convertMembersToUsers = async (
  members: { value: string }[],
  baseData: StixObject,
  bundle: StixBundle,
) => {
  return convertMembersToUsersFromElements(members, [baseData], bundle);
};

/**
 * Returns the list of all users authorized based on given members array,
 * resolving dynamic targets (ASSIGNEES, PARTICIPANTS, etc.) from multiple source elements.
 *
 * @param members Array of members.
 * @param sourceElements Array of STIX elements to extract dynamic targets from.
 * @param bundle Stix bundle transiting through playbook components.
 * @returns List of users.
 */
export const convertMembersToUsersFromElements = async (
  members: { value: string }[],
  sourceElements: StixObject[],
  bundle: StixBundle,
) => {
  if (isEmptyField(members)) return [];
  const platformUsers = await getEntitiesListFromCache<AuthUser>(
    executionContext('playbook_components'),
    AUTOMATION_MANAGER_USER,
    ENTITY_TYPE_USER,
  );

  const membersIdsSet = new Set<string>();
  members?.forEach((m) => {
    if (m.value === 'AUTHOR') {
      for (const element of sourceElements) {
        const refId = element.extensions[STIX_EXT_OCTI].created_by_ref_id;
        if (refId) membersIdsSet.add(refId);
      }
    } else if (m.value === 'CREATORS') {
      for (const element of sourceElements) {
        const creatorIds = element.extensions[STIX_EXT_OCTI].creator_ids;
        if (creatorIds) creatorIds.forEach((id: string) => membersIdsSet.add(id));
      }
    } else if (m.value === 'ASSIGNEES') {
      for (const element of sourceElements) {
        const assigneeIds = element.extensions[STIX_EXT_OCTI].assignee_ids;
        if (assigneeIds) assigneeIds.forEach((id: string) => membersIdsSet.add(id));
      }
    } else if (m.value === 'PARTICIPANTS') {
      for (const element of sourceElements) {
        const participantIds = element.extensions[STIX_EXT_OCTI].participant_ids;
        if (participantIds) participantIds.forEach((id: string) => membersIdsSet.add(id));
      }
    } else if (m.value === 'BUNDLE_ORGANIZATIONS') {
      const bundleOrganizations = bundle.objects.filter((o) => o.extensions[STIX_EXT_OCTI].type === ENTITY_TYPE_IDENTITY_ORGANIZATION);
      bundleOrganizations.forEach((o) => membersIdsSet.add(o.extensions[STIX_EXT_OCTI].id));
    } else {
      membersIdsSet.add(m.value);
    }
  });

  const membersIds = [...membersIdsSet];

  const users = platformUsers.filter((user) => {
    if (isInternalUser(user)) return false;
    const isDirectlyAuthorized = membersIds.includes(user.id);
    const isAuthorizedByGroup = user.groups.some((g) => membersIds.includes(g.internal_id));
    const isAuthorizedByOrganization = user.organizations.some((o) => membersIds.includes(o.internal_id));
    return isDirectlyAuthorized || isAuthorizedByGroup || isAuthorizedByOrganization;
  });
  return R.uniqBy(R.prop('id'), users);
};

export const applyOperationFieldPatch = (element: StixObject, patchObject: {
  key: string;
  value: any[];
  operation: 'add' | 'replace' | 'remove';
}[]) => {
  if (!element.extensions[STIX_EXT_OCTI].opencti_upsert_operations) {
    element.extensions[STIX_EXT_OCTI].opencti_upsert_operations = [];
  }
  pushAll(element.extensions[STIX_EXT_OCTI].opencti_upsert_operations, patchObject);
};

export const deleteLinksAndAllChildren = (definition: ComponentDefinition, links: LinkDefinition[]) => {
  // Resolve all nodes to delete
  const linksToDelete = links;
  const nodesToDelete = [] as NodeDefinition[];
  let childrenLinks = [] as LinkDefinition[];
  // Resolve children nodes
  let childrenNodes = definition.nodes.filter((n) => links.map((o) => o.to.id).includes(n.id));
  if (childrenNodes.length > 0) {
    pushAll(nodesToDelete, childrenNodes);
    childrenLinks = definition.links.filter((n) => childrenNodes.map((o) => o.id).includes(n.from.id));
  }
  while (childrenLinks.length > 0) {
    pushAll(linksToDelete, childrenLinks);
    // Resolve children nodes not already in nodesToDelete
    childrenNodes = definition.nodes.filter((n) => linksToDelete.map((o) => o.to.id).includes(n.id) && !nodesToDelete.map((o) => o.id).includes(n.id));
    if (childrenNodes.length > 0) {
      pushAll(nodesToDelete, childrenNodes);

      childrenLinks = definition.links.filter((n) => childrenNodes.map((o) => o.id).includes(n.from.id));
    } else {
      childrenLinks = [];
    }
    logApp.info('Delete links and children loop', { nodesToDelete, linksToDelete });
  }
  return {
    nodes: definition.nodes.filter((n) => !nodesToDelete.map((o) => o.id).includes(n.id)),
    links: definition.links.filter((n) => !linksToDelete.map((o) => o.id).includes(n.id)),
  };
};

interface ConfigurationSchemaLike {
  properties?: Record<string, { type?: string; oneOf?: unknown[]; items?: { oneOf?: unknown[] } } | undefined>;
  required?: readonly string[];
}

const isEmptyConfigurationValue = (value: unknown): boolean => {
  if (value === undefined || value === null) return true;
  if (typeof value === 'string') return value.trim().length === 0;
  if (Array.isArray(value)) return value.length === 0;
  return false;
};

/**
 * Required configuration fields the user must pick a value for and left empty (issue #8353).
 * A field counts when the component schema requires it and it is a choice: a string with
 * oneOf options (connector, rule, container type, email template, AI agent) or an array
 * (notifiers, recipients, organizations, actions). Free text and time fields are not checked:
 * the editor leaves the cron trigger time unset for an hourly period on purpose.
 */
export const missingRequiredConfigurationFields = (
  schema: ConfigurationSchemaLike | undefined,
  configuration: Record<string, unknown>,
): string[] => {
  if (!schema?.required || !schema.properties) return [];
  return schema.required.filter((field) => {
    const property = schema.properties?.[field];
    if (!property) return false;
    const isChoice = property.type === 'array' || (property.type === 'string' && Array.isArray(property.oneOf));
    return isChoice && isEmptyConfigurationValue(configuration[field]);
  });
};

/**
 * Refuse a node whose configuration leaves a required choice empty (add, replace and insert).
 *
 * @param component Component of the node.
 * @param config Parsed node configuration.
 * @throws FunctionalError listing the missing fields.
 */
export const assertNodeConfigurationIsComplete = (component: PlaybookComponent<object>, config: Record<string, unknown>) => {
  const missing = missingRequiredConfigurationFields(component.configuration_schema as ConfigurationSchemaLike | undefined, config);
  if (missing.length > 0) {
    throw FunctionalError('Playbook node configuration misses required fields', { component_id: component.id, missing });
  }
};

/**
 * Check the filters of a node configuration and build the configuration to store:
 * the cron trigger filters are converted, the other components' filters must be
 * compatible with stix matching.
 *
 * @param context Auth context.
 * @param user User saving the node.
 * @param componentId Component of the node.
 * @param config Node configuration, parsed by parsePlaybookNodeInputConfiguration.
 * @param userId Id the "@me" filter values resolve to.
 * @returns The stringified configuration to store.
 */
export const checkPlaybookFiltersAndBuildConfigWithCorrectFilters = async (
  context: AuthContext,
  user: AuthUser,
  componentId: string,
  config: Record<string, unknown>,
  userId: string,
) => {
  let stringifiedFilters;
  if (config.filters) {
    const filterGroup = JSON.parse(config.filters as string) as FilterGroup;
    if (componentId === PLAYBOOK_INTERNAL_DATA_CRON.id) {
      // the cron component runs its filters against the database
      checkApiFilterGroup(user, filterGroup);
      const convertedFilters = await checkAndConvertFilters(context, user, filterGroup, userId, elFindByIds as FiltersIdsFinder, { noFiltersConvert: true });
      stringifiedFilters = JSON.stringify(convertedFilters);
    } else {
      // our stix matching is currently limited, we need to validate the input filters
      await validateFilterGroupForStixMatch(context, user, filterGroup);
      stringifiedFilters = config.filters;
    }
  }
  return JSON.stringify({ ...config, filters: stringifiedFilters });
};

/**
 * Update the playbook definition nodes to the new scope format.
 * If the version is compatible, the nodes configuration is updated to use applyToElements.
 * If no definition is provided, return undefined.
 *
 * @param playbookDefinition Stringified playbook definition to migrate.
 * @param version Version of the platform that exported the playbook.
 * @returns Updated stringified playbook definition, or the original if version is not compatible.
 */
export const MINIMAL_COMPATIBLE_SCOPE_VERSION = '7.260515.0';
export const updateImportedPlaybookDefinitionScope = (playbookDefinition: string | undefined, version: string) => {
  if (!playbookDefinition || semver.gt(version, MINIMAL_COMPATIBLE_SCOPE_VERSION)) {
    return playbookDefinition;
  }

  const listOfScopedPlaybookComponents = [
    PLAYBOOK_ACCESS_RESTRICTIONS_COMPONENT.id,
    PLAYBOOK_CONTAINER_WRAPPER_COMPONENT.id,
    PLAYBOOK_CREATE_INDICATOR_COMPONENT.id,
    PLAYBOOK_CREATE_OBSERVABLE_COMPONENT.id,
    PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.id,
    PLAYBOOK_REMOVE_ACCESS_RESTRICTIONS_COMPONENT.id,
    PLAYBOOK_SECURITY_COVERAGE_COMPONENT.id,
    PLAYBOOK_SHARING_COMPONENT.id,
    PLAYBOOK_UNSHARING_COMPONENT.id,
  ];

  const parsedPlaybookDefinition: ComponentDefinition = JSON.parse(playbookDefinition);

  const updateNode = (node: NodeDefinition) => {
    const configuration = JSON.parse(node.configuration);
    const { all, excludeMainElement, ...restOfConfig } = configuration;

    let finalConfig;

    if (!listOfScopedPlaybookComponents.includes(node.component_id)) {
      finalConfig = configuration;
    } else if (configuration?.applyToElements) {
      finalConfig = restOfConfig;
    } else if (all === true) {
      finalConfig = {
        ...restOfConfig,
        applyToElements: node.component_id === PLAYBOOK_CONTAINER_WRAPPER_COMPONENT.id && excludeMainElement
          ? playbookBundleElementsToApply.allExceptMain.value
          : playbookBundleElementsToApply.allElements.value,
      };
    } else {
      finalConfig = {
        ...restOfConfig,
        applyToElements: playbookBundleElementsToApply.onlyMain.value,
      };
    }

    return {
      ...node,
      configuration: JSON.stringify(finalConfig),
    };
  };
  const nodes = parsedPlaybookDefinition.nodes.map((node: any) => updateNode(node));
  const finalPlaybookDefinition = JSON.stringify({
    ...parsedPlaybookDefinition,
    nodes,
  });
  return finalPlaybookDefinition;
};

/**
 * Tell whether a parsed JSON value is an object (not an array, a primitive or null).
 *
 * @param value Parsed JSON value.
 * @returns True if the value is a JSON object.
 */
const isJSONObject = (value: unknown): value is Record<string, unknown> => {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
};

/**
 * Parse a value that must be a string holding a JSON object.
 *
 * @param value Value to parse.
 * @param errorMessage Message of the FunctionalError thrown when the value is invalid.
 * @param errorData Context added to the FunctionalError.
 * @returns The parsed object.
 * @throws FunctionalError if the value is not a string holding a JSON object.
 */
const parseJSONObject = (value: unknown, errorMessage: string, errorData: Record<string, unknown>): Record<string, unknown> => {
  if (typeof value !== 'string') {
    throw FunctionalError(errorMessage, {
      ...errorData,
      reason: 'Expected a stringified JSON object',
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (error) {
    throw FunctionalError(errorMessage, {
      ...errorData,
      reason: (error as Error).message,
    });
  }

  if (!isJSONObject(parsed)) {
    throw FunctionalError(errorMessage, {
      ...errorData,
      reason: 'Expected a JSON object',
    });
  }
  return parsed;
};

// Configuration fields holding stringified filters, parsed again by the components and the cache manager.
const PLAYBOOK_NODE_FILTER_FIELDS = ['filters', 'applyWithFilters'];

/**
 * Parse a playbook node configuration: a string holding a JSON object, whose
 * stringified filters fields hold JSON objects too. Syntax only: the keys and
 * ids a filter names vary per platform, they are checked when a node is saved
 * from the editor and adjusted after an import.
 *
 * @param configuration Stringified node configuration.
 * @param errorData Context identifying the node in the FunctionalError.
 * @returns The parsed configuration.
 * @throws FunctionalError if the configuration or one of its filters is invalid.
 */
const parsePlaybookNodeConfiguration = (configuration: unknown, errorData: Record<string, unknown>): Record<string, unknown> => {
  const config = parseJSONObject(configuration, 'Playbook node configuration is not valid JSON', errorData);
  PLAYBOOK_NODE_FILTER_FIELDS.forEach((field) => {
    const value = config[field];
    if (value !== undefined && value !== null && value !== '') {
      parseJSONObject(value, 'Playbook node filters are not valid JSON', {
        ...errorData,
        field,
      });
    }
  });
  return config;
};

/**
 * Check the filters of the nodes the server runs against the database (cron entry point) with the user
 * who writes the definition. The definition must have been parsed by parsePlaybookDefinition.
 */
export const checkPlaybookDefinitionFilters = (user: AuthUser, definition: ComponentDefinition) => {
  definition.nodes
    .filter((node) => node.component_id === PLAYBOOK_INTERNAL_DATA_CRON.id)
    .forEach((node) => {
      const config = parseJSONObject(node.configuration, 'Playbook node configuration is not valid JSON', {});
      if (typeof config.filters === 'string') {
        checkApiFilterGroupString(user, config.filters);
      }
    });
};

/**
 * Parse the configuration of a node sent by the add, replace and insert node
 * mutations. An empty configuration is valid and stands for an empty object.
 *
 * @param input Node input.
 * @returns The parsed configuration.
 * @throws FunctionalError if the configuration or one of its filters is invalid.
 */
export const parsePlaybookNodeInputConfiguration = (input: Pick<PlaybookAddNodeInput, 'name' | 'component_id' | 'configuration'>) => {
  if (!input.configuration) {
    return {};
  }

  return parsePlaybookNodeConfiguration(input.configuration, {
    name: input.name,
    component_id: input.component_id,
  });
};

/**
 * Parse a stringified playbook definition, as written whole by an import, a
 * duplication or the playbook_definition field patch: it must hold nodes and
 * links arrays, and each node a valid configuration. Unlike a node input, a
 * stored node needs a non-empty configuration: the components, the cache
 * manager and the import scope migration all parse it.
 *
 * @param rawDefinition Stringified playbook definition.
 * @returns The parsed definition.
 * @throws FunctionalError if the definition or the configuration of one of its nodes is invalid.
 */
export const parsePlaybookDefinition = (rawDefinition: string): ComponentDefinition => {
  const definition = parseJSONObject(rawDefinition, 'Playbook definition is not valid JSON', {});
  const {
    nodes,
    links,
  } = definition;
  if (!Array.isArray(nodes) || !nodes.every(isJSONObject) || !Array.isArray(links) || !links.every(isJSONObject)) {
    throw FunctionalError('Playbook definition must hold nodes and links arrays of objects');
  }

  nodes.forEach((node) => parsePlaybookNodeConfiguration(node.configuration, {
    node_id: node.id,
    name: node.name,
    component_id: node.component_id,
  }));
  return definition as unknown as ComponentDefinition;
};
