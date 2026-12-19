/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import { v4 as uuidv4 } from 'uuid';
import type { FileHandle } from 'fs/promises';
import { BUS_TOPICS } from '../../config/conf';
import { createEntity, deleteElementById, patchAttribute, stixLoadById, stixLoadByIds, stixLoadByFilters, updateAttribute } from '../../database/middleware';
import { type EntityOptions, internalFindByIds, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { deleteAllPlaybookExecutions, deletePlaybookSkippedEvents, notify } from '../../database/redis';
import type { DomainFindById } from '../../domain/domainTypes';
import { ABSTRACT_INTERNAL_OBJECT, ABSTRACT_STIX_CORE_OBJECT } from '../../schema/general';
import type { AuthContext, AuthUser } from '../../types/user';
import { type EditInput, type FilterGroup, type PlaybookAddInput, type PlaybookAddLinkInput, type PlaybookAddNodeInput, type PositionInput } from '../../generated/graphql';
import type { BasicStoreEntityPlaybook, ComponentDefinition } from './playbook-types';
import { ENTITY_TYPE_PLAYBOOK } from './playbook-types';
import { PLAYBOOK_COMPONENTS, type StreamConfiguration } from './playbook-components';
import xtmOneClient from '../xtm/one/xtm-one-client';
import { getEnrollmentEligibility, excludeEntitiesByIds, matchPlaybooksToEntities, type StixFilterMatchFn, ENROLLMENT_PLAYBOOK_EVALUATION_LIMIT } from './playbook-enrollment';
import { FunctionalError, UnsupportedError } from '../../config/errors';
import { type BasicStoreEntityOrganization, ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
import { isStixMatchFilterGroup } from '../../utils/filtering/filtering-stix/stix-filtering';
import { registerConnectorQueues, unregisterConnector } from '../connector/connector-rabbitmq';
import { getEntitiesListFromCache } from '../../database/cache';
import { SYSTEM_USER } from '../../utils/access';
import { checkEnterpriseEdition, isEnterpriseEdition } from '../../enterprise-edition/ee';
import pjson from '../../../package.json';
import { extractContentFrom } from '../../utils/fileToContent';
import { publishUserAction } from '../../listener/UserActionListener';
import { isCompatibleVersionWithMinimal } from '../../utils/version';
import { buildPagination } from '../../database/utils';
import {
  assertNodeConfigurationIsComplete,
  checkPlaybookDefinitionFilters,
  checkPlaybookFiltersAndBuildConfigWithCorrectFilters,
  deleteLinksAndAllChildren,
  parsePlaybookDefinition,
  parsePlaybookNodeInputConfiguration,
  updateImportedPlaybookDefinitionScope,
} from './playbook-utils';
import { assertDefinitionRunAsAllowed, assertRunAsUserAllowed, type RunAsConfiguration, sanitizeDefinitionRunAs } from './components/ai-agent-shared';
import { assertCreatorActionsAllowed, PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT } from './components/manipulate-knowledge-component';

const MINIMAL_COMPATIBLE_VERSION = '6.7.14';

export const findById: DomainFindById<BasicStoreEntityPlaybook> = async (context: AuthContext, user: AuthUser, playbookId: string) => {
  await checkEnterpriseEdition(context);
  return storeLoadById(context, user, playbookId, ENTITY_TYPE_PLAYBOOK);
};

export const findPlaybookPaginated = async (context: AuthContext, user: AuthUser, opts: EntityOptions<BasicStoreEntityPlaybook>) => {
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return buildPagination<BasicStoreEntityPlaybook>(0, null, [], 0);
  }
  return pageEntitiesConnection<BasicStoreEntityPlaybook>(context, user, [ENTITY_TYPE_PLAYBOOK], opts);
};

export const findPlaybooksForEntity = async (context: AuthContext, user: AuthUser, id: string) => {
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return [];
  }
  const stixEntity = await stixLoadById(context, user, id);
  const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(context, SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
  const filteredPlaybooks = [];
  for (let playbookIndex = 0; playbookIndex < playbooks.length; playbookIndex += 1) {
    const playbook = playbooks[playbookIndex];
    if (playbook.playbook_definition) {
      const def = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
      const instance = def.nodes.find((n) => n.id === playbook.playbook_start);
      if (instance && (instance.component_id === 'PLAYBOOK_INTERNAL_DATA_STREAM' || instance.component_id === 'PLAYBOOK_INTERNAL_MANUAL_TRIGGER')) {
        const { filters, canEnrollManually } = JSON.parse(instance.configuration ?? '{}') as StreamConfiguration;
        const isAvailableForManualEnrollment = canEnrollManually ?? true;
        if (!isAvailableForManualEnrollment) continue;

        const jsonFilters = filters ? JSON.parse(filters) : null;
        const isMatch = await isStixMatchFilterGroup(context, SYSTEM_USER, stixEntity, jsonFilters);
        if (isMatch) {
          filteredPlaybooks.push(playbook);
        }
      }
    }
  }
  return filteredPlaybooks;
};

// Explain why a playbook is not in the list findPlaybooksForEntity returns for an entity.
// The checks mirror findPlaybooksForEntity in the same order, so the eligibility itself never changes:
// this only gives the caller the actual reason instead of a generic "does not exist".
export const PLAYBOOK_NOT_RUNNABLE_REASONS = {
  NOT_FOUND: 'NOT_FOUND',
  ENTERPRISE_EDITION_REQUIRED: 'ENTERPRISE_EDITION_REQUIRED',
  ENTRY_COMPONENT_NOT_MANUAL: 'ENTRY_COMPONENT_NOT_MANUAL',
  MANUAL_ENROLLMENT_DISABLED: 'MANUAL_ENROLLMENT_DISABLED',
  ENTITY_NOT_FOUND: 'ENTITY_NOT_FOUND',
  FILTER_MISMATCH: 'FILTER_MISMATCH',
} as const;

export const buildPlaybookNotRunnableError = async (context: AuthContext, user: AuthUser, id: string, entityId: string) => {
  const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(context, SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
  const playbook = playbooks.find((p) => p.id === id);
  if (!playbook) {
    return FunctionalError('Playbook does not exist', { id, entityId, reason: PLAYBOOK_NOT_RUNNABLE_REASONS.NOT_FOUND });
  }
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return FunctionalError(`Playbook ${playbook.name} cannot be run manually: Enterprise Edition is not enabled`, {
      id,
      entityId,
      reason: PLAYBOOK_NOT_RUNNABLE_REASONS.ENTERPRISE_EDITION_REQUIRED,
    });
  }
  const def = playbook.playbook_definition ? JSON.parse(playbook.playbook_definition) as ComponentDefinition : null;
  const instance = def?.nodes.find((n) => n.id === playbook.playbook_start);
  const componentId = instance?.component_id;
  if (!instance || (componentId !== 'PLAYBOOK_INTERNAL_DATA_STREAM' && componentId !== 'PLAYBOOK_INTERNAL_MANUAL_TRIGGER')) {
    return FunctionalError(`Playbook ${playbook.name} cannot be run manually (its entry component is ${componentId ?? 'not defined'})`, {
      id,
      entityId,
      reason: PLAYBOOK_NOT_RUNNABLE_REASONS.ENTRY_COMPONENT_NOT_MANUAL,
      component: componentId ?? null,
    });
  }
  const { filters, canEnrollManually } = JSON.parse(instance.configuration ?? '{}') as StreamConfiguration;
  if (!(canEnrollManually ?? true)) {
    return FunctionalError(`Playbook ${playbook.name} does not allow manual enrollment`, {
      id,
      entityId,
      reason: PLAYBOOK_NOT_RUNNABLE_REASONS.MANUAL_ENROLLMENT_DISABLED,
    });
  }
  const stixEntity = await stixLoadById(context, user, entityId);
  if (!stixEntity) {
    return FunctionalError('Entity does not exist', { id, entityId, reason: PLAYBOOK_NOT_RUNNABLE_REASONS.ENTITY_NOT_FOUND });
  }
  return FunctionalError(`Entity does not match the entry filter of playbook ${playbook.name}`, {
    id,
    entityId,
    reason: PLAYBOOK_NOT_RUNNABLE_REASONS.FILTER_MISMATCH,
    filters: filters ? JSON.parse(filters) : null,
  });
};

const getEligiblePlaybooksForEnrollment = async (context: AuthContext) => {
  const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(context, SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
  return playbooks.map(getEnrollmentEligibility).filter((e): e is NonNullable<typeof e> => e !== null);
};

export const findPlaybooksForEnrollment = async (
  context: AuthContext,
  user: AuthUser,
  ids: string[],
) => {
  await checkEnterpriseEdition(context);
  const eligible = await getEligiblePlaybooksForEnrollment(context);
  if (eligible.length === 0) return [];
  const cappedIds = ids.slice(0, ENROLLMENT_PLAYBOOK_EVALUATION_LIMIT);
  const stixEntities = await stixLoadByIds(context, user, cappedIds);
  const isEntityMatchingFilterGroup: StixFilterMatchFn = (entity, filters) => isStixMatchFilterGroup(context, SYSTEM_USER, entity, filters);
  return matchPlaybooksToEntities(eligible, stixEntities, isEntityMatchingFilterGroup);
};

export const findPlaybooksForEnrollmentByFilters = async (
  context: AuthContext,
  user: AuthUser,
  filters: FilterGroup | null,
  search: string | null,
  excludedIds: string[],
): Promise<BasicStoreEntityPlaybook[]> => {
  await checkEnterpriseEdition(context);
  const eligible = await getEligiblePlaybooksForEnrollment(context);
  if (eligible.length === 0) return [];
  const stixEntities = await stixLoadByFilters(context, user, [ABSTRACT_STIX_CORE_OBJECT], {
    filters: filters ?? undefined,
    search: search ?? undefined,
    maxSize: ENROLLMENT_PLAYBOOK_EVALUATION_LIMIT,
  });
  const filteredEntities = excludeEntitiesByIds(stixEntities, excludedIds);
  if (filteredEntities.length === 0) return [];
  const isEntityMatchingFilterGroup: StixFilterMatchFn = (entity, filterGroup) => isStixMatchFilterGroup(context, SYSTEM_USER, entity, filterGroup);
  return matchPlaybooksToEntities(eligible, filteredEntities, isEntityMatchingFilterGroup);
};

// IDs of playbook components that delegate their work to an XTM One agent or flow
// and therefore only make sense to expose to playbook authors when an
// XTM One token is configured. Same gating contract as the Ask Ariane
// chatbot and the AI Insights drawers — listing them in the picker when
// the platform cannot reach XTM One would only let authors build nodes
// that no-op at runtime.
const XTM_ONE_DEPENDENT_COMPONENT_IDS: ReadonlySet<string> = new Set([
  'PLAYBOOK_AI_AGENT_TRANSFORM_COMPONENT',
  'PLAYBOOK_AI_AGENT_SEND_COMPONENT',
  'PLAYBOOK_XTM_ONE_FLOW_COMPONENT',
]);

export const availableComponents = async (context: AuthContext) => {
  await checkEnterpriseEdition(context);
  const xtmOneConfigured = xtmOneClient.isConfigured();
  return Object.values(PLAYBOOK_COMPONENTS).filter((component) => {
    return xtmOneConfigured || !XTM_ONE_DEPENDENT_COMPONENT_IDS.has(component.id);
  });
};

// Steps whose configuration names organizations by id: their names are resolved on read.
const ORGANIZATION_REFERENCING_COMPONENT_IDS: ReadonlySet<string> = new Set(['PLAYBOOK_SHARING_COMPONENT', 'PLAYBOOK_UNSHARING_COMPONENT']);

type OrganizationReference = string | { label?: string; value: string; deleted?: boolean };

export const getPlaybookDefinition = async (context: AuthContext, playbook: BasicStoreEntityPlaybook) => {
  await checkEnterpriseEdition(context);
  if (!playbook.playbook_definition) {
    return playbook.playbook_definition;
  }
  const definition = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const nodes = definition.nodes.filter((n) => ORGANIZATION_REFERENCING_COMPONENT_IDS.has(n.component_id) && n.configuration);
  if (nodes.length === 0) {
    return playbook.playbook_definition;
  }
  // Every organization a sharing step names is read again (#15012, #15762): a raw id gets its name,
  // and a label carried by an import or by an organization deleted since is checked against the
  // platform. One that no longer exists keeps its last known label and is flagged deleted, so the
  // editor shows that the step has to be set again instead of a name that leads nowhere.
  const configurations = nodes.map((node) => ({ node, configuration: JSON.parse(node.configuration) as { organizations?: OrganizationReference[] } }));
  const organizationIds = configurations.flatMap(({ configuration }) => (configuration.organizations ?? [])
    .map((o) => (typeof o === 'string' ? o : o?.value))
    .filter((id): id is string => typeof id === 'string' && id.length > 0));
  if (organizationIds.length === 0) {
    return playbook.playbook_definition;
  }
  const organizationsByIds = await internalFindByIds(context, SYSTEM_USER, [...new Set(organizationIds)], {
    type: ENTITY_TYPE_IDENTITY_ORGANIZATION,
    baseData: true,
    baseFields: ['internal_id', 'name'],
    toMap: true,
  }) as unknown as { [k: string]: BasicStoreEntityOrganization };
  for (let i = 0; i < configurations.length; i += 1) {
    const { node, configuration } = configurations[i];
    configuration.organizations = (configuration.organizations ?? []).map((o) => {
      const id = typeof o === 'string' ? o : o.value;
      const organization = organizationsByIds[id];
      if (organization) {
        return { label: organization.name, value: id };
      }
      return { label: typeof o === 'string' ? id : (o.label ?? id), value: id, deleted: true };
    });
    node.configuration = JSON.stringify(configuration);
  }
  return JSON.stringify(definition);
};

/**
 * Check the configuration of a node sent by the add, replace and insert node
 * mutations, parsing it once: valid JSON, filters accepted by the component,
 * and the AI-agent `run_as` guardrail (the agent runs on behalf of the
 * configured user, so only the author themselves or a service account may be
 * selected; a configuration without `run_as` passes).
 *
 * @param context Auth context.
 * @param user User saving the node.
 * @param input Node input.
 * @returns The parsed configuration, and the stringified configuration to store.
 */
const prepareNodeConfiguration = async (context: AuthContext, user: AuthUser, input: PlaybookAddNodeInput) => {
  const config = parsePlaybookNodeInputConfiguration(input);
  const configuration = await checkPlaybookFiltersAndBuildConfigWithCorrectFilters(context, user, input.component_id, config, user.id);
  await assertRunAsUserAllowed(context, user, config.run_as as RunAsConfiguration | undefined);
  if (input.component_id === PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.id) {
    assertCreatorActionsAllowed(user, config);
  }
  return {
    config,
    configuration,
  };
};

// A playbook runs from a single entry point: its definition holds at most one
// parentless node (the entry point), and every link joins two existing nodes,
// leaving an out port of its source. A definition with several roots cannot
// run and cannot be laid out by the editor, so no write may store one: every
// mutation that changes nodes or links checks the result here first.
// playbookUpdatePositions is the one exception: it only moves nodes, so it
// cannot create a root, and a legacy definition stays movable while it is repaired.
export const assertPlaybookDefinitionIsValid = (definition: ComponentDefinition) => {
  const nodes = definition.nodes ?? [];
  const links = definition.links ?? [];
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  links.forEach((link) => {
    const source = nodeById.get(link.from?.id);
    if (!source || !nodeById.has(link.to?.id)) {
      throw FunctionalError('Playbook link must connect existing nodes', { link_id: link.id });
    }
    const sourceComponent = PLAYBOOK_COMPONENTS[source.component_id];
    if (!sourceComponent) {
      throw FunctionalError('Playbook link source component not found', { link_id: link.id, component_id: source.component_id });
    }
    if (!sourceComponent.ports.some((p) => p.id === link.from.port && p.type === 'out')) {
      throw FunctionalError('Playbook link must leave an out port of its source node', { link_id: link.id, port: link.from.port });
    }
  });
  const linkTargets = new Set(links.map((l) => l.to.id));
  const roots = nodes.filter((n) => !linkTargets.has(n.id));
  if (roots.length > 1 || (nodes.length > 0 && roots.length === 0)) {
    throw FunctionalError('Playbook must have a single entry point: every other node needs a parent', { root_ids: roots.map((n) => n.id) });
  }
  // The sole root is the node the playbook starts from: it must be an entry
  // point component, and an entry point component is never reached by a link.
  const [root] = roots;
  if (root && !PLAYBOOK_COMPONENTS[root.component_id]?.is_entry_point) {
    throw FunctionalError('Playbook root must be an entry point component', { node_id: root.id, component_id: root.component_id });
  }
  nodes.forEach((n) => {
    if (PLAYBOOK_COMPONENTS[n.component_id]?.is_entry_point && linkTargets.has(n.id)) {
      throw FunctionalError('Playbook entry point cannot have a parent', { node_id: n.id });
    }
  });
};

/**
 * Check the structure of a whole stringified definition, as written by an import,
 * a duplication or the playbook_definition field patch. These paths never go
 * through the node mutations, so each step configuration is parsed here: a
 * malformed one would be stored and only fail when the playbook runs, the
 * cache manager reads it or the editor opens the step.
 * The filters are not checked: use assertPlaybookDefinitionStringIsValid when the definition is written by a user.
 *
 * @param rawDefinition Stringified playbook definition. An empty one is skipped.
 * @throws FunctionalError if the definition is invalid.
 */
export const assertPlaybookDefinitionStringIsWellFormed = (rawDefinition: string | null | undefined) => {
  if (!rawDefinition) {
    return;
  }
  assertPlaybookDefinitionIsValid(parsePlaybookDefinition(rawDefinition));
};

/**
 * Same check as assertPlaybookDefinitionStringIsWellFormed, plus the filters of the nodes run
 * against the database, which must be accepted for the user who writes them.
 */
export const assertPlaybookDefinitionStringIsValid = (rawDefinition: string | null | undefined, user: AuthUser) => {
  if (!rawDefinition) {
    return;
  }
  const definition = parsePlaybookDefinition(rawDefinition);
  assertPlaybookDefinitionIsValid(definition);
  checkPlaybookDefinitionFilters(user, definition);
};

/**
 * The creator check of the node mutations, on a whole stringified definition
 * already checked by assertPlaybookDefinitionStringIsValid: the import, the
 * duplication and the playbook_definition field patch never go through them.
 *
 * @param user User writing the definition.
 * @param rawDefinition Stringified playbook definition. An empty one is skipped.
 */
export const assertDefinitionCreatorActionsAllowed = (user: AuthUser, rawDefinition: string | null | undefined) => {
  if (!rawDefinition) {
    return;
  }
  parsePlaybookDefinition(rawDefinition).nodes
    .filter((node) => node.component_id === PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.id)
    .forEach((node) => assertCreatorActionsAllowed(user, JSON.parse(node.configuration)));
};

export const playbookAddNode = async (context: AuthContext, user: AuthUser, id: string, input: PlaybookAddNodeInput) => {
  await checkEnterpriseEdition(context);
  const {
    config,
    configuration,
  } = await prepareNodeConfiguration(context, user, input);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition ?? '{}') as ComponentDefinition;
  const relatedComponent = PLAYBOOK_COMPONENTS[input.component_id];
  if (!relatedComponent) {
    throw UnsupportedError('Playbook related component not found', { input });
  }
  assertNodeConfigurationIsComplete(relatedComponent, config);
  const existingEntryPoint = definition.nodes.find((n) => PLAYBOOK_COMPONENTS[n.component_id]?.is_entry_point);
  if (relatedComponent.is_entry_point && existingEntryPoint) {
    throw UnsupportedError('Playbook multiple entrypoint is not supported', { input });
  }
  const { parentNodeId, parentPortId } = input;
  if (Boolean(parentNodeId) !== Boolean(parentPortId)) {
    throw FunctionalError('Playbook node parent needs both parentNodeId and parentPortId', { parentNodeId, parentPortId });
  }
  if (relatedComponent.is_entry_point && parentNodeId) {
    throw FunctionalError('Playbook entry point cannot have a parent', { parentNodeId });
  }
  if (!relatedComponent.is_entry_point && !parentNodeId) {
    throw FunctionalError('Playbook node needs a parent: only the entry point has none, give parentNodeId and parentPortId', { component_id: input.component_id });
  }
  const nodeId = uuidv4();
  definition.nodes.push({
    id: nodeId,
    name: input.name,
    position: input.position,
    component_id: input.component_id,
    configuration,
    description: input.description || undefined,
  });
  // The node and the link to its parent are written in the same patch, so the
  // playbook never holds the node without its parent.
  if (parentNodeId && parentPortId) {
    definition.links.push({
      id: uuidv4(),
      from: { id: parentNodeId, port: parentPortId },
      to: { id: nodeId },
    });
  }
  assertPlaybookDefinitionIsValid(definition);
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  if (relatedComponent.is_entry_point) {
    patch.playbook_start = nodeId;
  }
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user).then(() => nodeId);
};

export const playbookUpdatePositions = async (context: AuthContext, user: AuthUser, id: string, positions: string) => {
  await checkEnterpriseEdition(context);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const nodesPositions = JSON.parse(positions);
  // Positions only: nodes and links are kept as stored, so the topology
  // invariant (assertPlaybookDefinitionIsValid) cannot be broken here and is
  // not re-checked, which keeps a legacy multi-root playbook movable.
  definition.nodes = definition.nodes.map((n) => {
    const position = nodesPositions.filter((o: { id: string; position: PositionInput }) => o.id === n.id).at(0);
    if (position) {
      return {
        ...n,
        position: position.position,
      };
    }
    return n;
  });
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  return patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch).then(() => id);
};

export const playbookReplaceNode = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  nodeId: string,
  input: PlaybookAddNodeInput,
) => {
  await checkEnterpriseEdition(context);
  const {
    config,
    configuration,
  } = await prepareNodeConfiguration(context, user, input);

  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const relatedComponent = PLAYBOOK_COMPONENTS[input.component_id];
  if (!relatedComponent) {
    throw UnsupportedError('Playbook related component not found', { id: input.component_id });
  }
  assertNodeConfigurationIsComplete(relatedComponent, config);
  const existingEntryPoint = definition.nodes.filter((n) => n.id !== nodeId).find((n) => PLAYBOOK_COMPONENTS[n.component_id]?.is_entry_point);
  if (relatedComponent.is_entry_point && existingEntryPoint) {
    throw UnsupportedError('Playbook multiple entrypoint is not supported');
  }
  // We need to re-compute port mapping
  const oldComponentId = definition.nodes.filter((n) => n.id === nodeId).at(0)?.component_id;
  if (!oldComponentId) {
    throw UnsupportedError('Old component not found');
  }
  const oldComponent = PLAYBOOK_COMPONENTS[oldComponentId];
  if (oldComponent.ports.length > relatedComponent.ports.length) {
    for (let i = oldComponent.ports.length - 1; i >= relatedComponent.ports.length; i--) {
      // Find all links to the port
      const linksToDelete = definition.links.filter((n) => n.from.id === nodeId && n.from.port === oldComponent.ports[i].id);
      const result = deleteLinksAndAllChildren(definition, linksToDelete);
      definition.nodes = result.nodes;
      definition.links = result.links;
    }
  }
  // Replace the node
  definition.nodes = definition.nodes.map((n) => {
    if (n.id === nodeId) {
      return {
        id: nodeId,
        name: input.name,
        position: input.position,
        component_id: input.component_id,
        configuration,
        description: input.description || undefined,
      };
    }
    return n;
  });
  assertPlaybookDefinitionIsValid(definition);
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user).then(() => nodeId);
};

export const playbookInsertNode = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  parentNodeId: string,
  parentPortId: string,
  childNodeId: string,
  input: PlaybookAddNodeInput,
) => {
  await checkEnterpriseEdition(context);
  const {
    config,
    configuration,
  } = await prepareNodeConfiguration(context, user, input);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const relatedComponent = PLAYBOOK_COMPONENTS[input.component_id];
  if (!relatedComponent) {
    throw UnsupportedError('Playbook related component not found', { id: input.component_id });
  }
  assertNodeConfigurationIsComplete(relatedComponent, config);
  const existingEntryPoint = definition.nodes.find((n) => PLAYBOOK_COMPONENTS[n.component_id]?.is_entry_point);
  if (relatedComponent.is_entry_point && existingEntryPoint) {
    throw UnsupportedError('Playbook multiple entrypoint is not supported');
  }
  // Add the new node
  const nodeId = uuidv4();
  definition.nodes.push({
    id: nodeId,
    name: input.name,
    position: input.position,
    component_id: input.component_id,
    configuration,
    description: input.description || undefined,
  });
  // Replace node with new position (an end step goes on a new branch: the child stays where it is)
  definition.nodes = definition.nodes.map((n) => {
    if (n.id === childNodeId && relatedComponent.ports.length > 0) {
      return {
        ...n,
        position: {
          x: n.position.x,
          y: n.position.y + 150,
        },
      };
    }
    return n;
  });
  // Replace links
  // Build the link between the new node and the parent
  const linkId = uuidv4();
  definition.links.push({
    id: linkId,
    from: {
      id: parentNodeId,
      port: parentPortId,
    },
    to: {
      id: nodeId,
    },
  });
  // Replace the link
  if (relatedComponent.ports.length > 0) {
    definition.links = definition.links.map((n) => {
      if (n.from.id === parentNodeId && n.from.port === parentPortId && n.to.id === childNodeId) {
        return {
          ...n,
          from: {
            id: nodeId,
            port: relatedComponent.ports.at(0)?.id ?? 'out',
          },
          to: {
            id: childNodeId,
          },
        };
      }
      return n;
    });
  }
  // An end-of-playbook step (no out port) cannot lead to the child: it is added as a new branch
  // on the same parent port, and the link parent -> child and every step after it are kept.
  assertPlaybookDefinitionIsValid(definition);
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user).then(() => ({ nodeId, linkId }));
};

// Single-step delete: the node goes, and each of its children is linked to each of the node's
// parents on the same out port, so the steps after it stay wired (an existing link is not
// duplicated). The entry point has no parent to hand its children to, so it is refused when
// it has children.
export const removePlaybookNodeKeepChildren = (definition: ComponentDefinition, nodeId: string): ComponentDefinition => {
  const node = definition.nodes.find((n) => n.id === nodeId);
  if (!node) {
    throw FunctionalError('Playbook node not found', { node_id: nodeId });
  }
  const incoming = definition.links.filter((l) => l.to.id === nodeId);
  const childIds = [...new Set(definition.links.filter((l) => l.from.id === nodeId).map((l) => l.to.id))];
  if (PLAYBOOK_COMPONENTS[node.component_id]?.is_entry_point && childIds.length > 0) {
    throw FunctionalError('Playbook entry point cannot be deleted alone: its steps would have no parent', { node_id: nodeId });
  }
  const links = definition.links.filter((l) => l.from.id !== nodeId && l.to.id !== nodeId);
  incoming.forEach((parentLink) => {
    childIds.forEach((childId) => {
      const exists = links.some((l) => l.from.id === parentLink.from.id && l.from.port === parentLink.from.port && l.to.id === childId);
      if (!exists) {
        links.push({ id: uuidv4(), from: { id: parentLink.from.id, port: parentLink.from.port }, to: { id: childId } });
      }
    });
  });
  return { ...definition, nodes: definition.nodes.filter((n) => n.id !== nodeId), links };
};

export const playbookDeleteNode = async (context: AuthContext, user: AuthUser, id: string, nodeId: string, keepChildren?: boolean | null) => {
  await checkEnterpriseEdition(context);
  const playbook = await findById(context, user, id);
  const parsed = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  if (keepChildren) {
    const kept = removePlaybookNodeKeepChildren(parsed, nodeId);
    assertPlaybookDefinitionIsValid(kept);
    assertPlaybookDefinitionIsAcyclicAndReachable(kept);
    const keptPatch: any = { playbook_definition: JSON.stringify(kept) };
    const { element: keptElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, keptPatch);
    return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, keptElem, user);
  }
  const definition = parsed;
  definition.nodes = definition.nodes.filter((n) => n.id !== nodeId);
  // Also delete all links going to this node (all links from this node are deleted after)
  definition.links = definition.links.filter((n) => n.to.id !== nodeId);
  // Delete all children
  const linksToDelete = definition.links.filter((n) => n.from.id === nodeId);
  const result = deleteLinksAndAllChildren(definition, linksToDelete);
  definition.nodes = result.nodes;
  definition.links = result.links;
  assertPlaybookDefinitionIsValid(definition);
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user);
};

export const playbookAddLink = async (context: AuthContext, user: AuthUser, id: string, input: PlaybookAddLinkInput) => {
  await checkEnterpriseEdition(context);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition ?? '{}') as ComponentDefinition;
  // Check from consistency
  const node = definition.nodes.find((n) => n.id === input.from_node);
  if (!node) {
    throw UnsupportedError('Playbook link node from not found', { id: input.from_node });
  }
  const nodePort = PLAYBOOK_COMPONENTS[node.component_id].ports.find((p) => p.id === input.from_port);
  if (!nodePort || nodePort.type === 'in') {
    throw UnsupportedError('Playbook link invalid from configuration');
  }
  // Check existing link
  const existingLink = definition.links.find((l) => l.from.id === input.from_node && l.from.port === input.from_port && l.to.id === input.to_node);
  if (existingLink) {
    throw UnsupportedError('Playbook link duplication is not possible');
  }
  // Check to consistency
  const toNode = definition.nodes.find((n) => n.id === input.to_node);
  if (!toNode) {
    throw UnsupportedError('Playbook link node from not found', { id: input.to_node });
  }
  // Build the link
  const linkId = uuidv4();
  definition.links.push({
    id: linkId,
    from: {
      id: input.from_node,
      port: input.from_port,
    },
    to: {
      id: input.to_node,
    },
  });
  assertPlaybookDefinitionIsValid(definition);
  const patch = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user).then(() => linkId);
};

// Rewiring writes (playbookRelink, playbookMoveNode) change the topology without adding or
// removing nodes: on top of the single-root invariant, the result must stay acyclic and every
// node must stay reachable from the entry point.
export const assertPlaybookDefinitionIsAcyclicAndReachable = (definition: ComponentDefinition) => {
  const nodes = definition.nodes ?? [];
  const links = definition.links ?? [];
  const children = new Map<string, string[]>();
  links.forEach((l) => {
    if (!children.has(l.from.id)) children.set(l.from.id, []);
    children.get(l.from.id)!.push(l.to.id);
  });
  const state = new Map<string, 'open' | 'done'>();
  nodes.forEach((start) => {
    if (state.has(start.id)) return;
    const stack = [{ id: start.id, next: 0 }];
    state.set(start.id, 'open');
    while (stack.length) {
      const frame = stack[stack.length - 1];
      const out = children.get(frame.id) ?? [];
      if (frame.next < out.length) {
        const target = out[frame.next];
        frame.next += 1;
        const s = state.get(target);
        if (s === 'open') {
          throw FunctionalError('Playbook links cannot form a cycle', { node_id: target });
        }
        if (!s) {
          state.set(target, 'open');
          stack.push({ id: target, next: 0 });
        }
      } else {
        state.set(frame.id, 'done');
        stack.pop();
      }
    }
  });
  const linkTargets = new Set(links.map((l) => l.to.id));
  const root = nodes.find((n) => !linkTargets.has(n.id));
  if (!root) return;
  const reached = new Set([root.id]);
  const queue = [root.id];
  while (queue.length) {
    const current = queue.shift()!;
    (children.get(current) ?? []).forEach((child) => {
      if (!reached.has(child)) {
        reached.add(child);
        queue.push(child);
      }
    });
  }
  const orphans = nodes.filter((n) => !reached.has(n.id)).map((n) => n.id);
  if (orphans.length > 0) {
    throw FunctionalError('Playbook nodes must stay reachable from the entry point', { node_ids: orphans });
  }
};

const assertOutPort = (definition: ComponentDefinition, nodeId: string, portId: string) => {
  const node = definition.nodes.find((n) => n.id === nodeId);
  if (!node) {
    throw FunctionalError('Playbook node not found', { node_id: nodeId });
  }
  const port = PLAYBOOK_COMPONENTS[node.component_id]?.ports.find((p) => p.id === portId);
  if (!port || port.type !== 'out') {
    throw FunctionalError('Playbook link must leave an out port of its source node', { node_id: nodeId, port: portId });
  }
};

const writeRewiredDefinition = async (context: AuthContext, user: AuthUser, id: string, definition: ComponentDefinition) => {
  assertPlaybookDefinitionIsValid(definition);
  assertPlaybookDefinitionIsAcyclicAndReachable(definition);
  const patch = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user);
};

// Re-point one link in a single write: its target, and optionally its source node and out port.
export const playbookRelink = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  linkId: string,
  toNodeId: string,
  fromNodeId?: string | null,
  fromPortId?: string | null,
) => {
  await checkEnterpriseEdition(context);
  if (Boolean(fromNodeId) !== Boolean(fromPortId)) {
    throw FunctionalError('Playbook relink needs both fromNodeId and fromPortId to change the source', { fromNodeId, fromPortId });
  }
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition ?? '{}') as ComponentDefinition;
  definition.nodes = definition.nodes ?? [];
  definition.links = definition.links ?? [];
  const link = definition.links.find((l) => l.id === linkId);
  if (!link) {
    throw FunctionalError('Playbook link not found', { link_id: linkId });
  }
  const from = { id: fromNodeId ?? link.from.id, port: fromPortId ?? link.from.port };
  assertOutPort(definition, from.id, from.port);
  if (!definition.nodes.some((n) => n.id === toNodeId)) {
    throw FunctionalError('Playbook node not found', { node_id: toNodeId });
  }
  if (from.id === toNodeId) {
    throw FunctionalError('Playbook links cannot form a cycle', { node_id: toNodeId });
  }
  const duplicate = definition.links.some((l) => l.id !== linkId && l.from.id === from.id && l.from.port === from.port && l.to.id === toNodeId);
  if (duplicate) {
    throw FunctionalError('Playbook link duplication is not possible', { link_id: linkId });
  }
  definition.links = definition.links.map((l) => (l.id === linkId ? { ...l, from, to: { id: toNodeId } } : l));
  await writeRewiredDefinition(context, user, id, definition);
  return linkId;
};

// Move a node and its branch under another out port in a single write: every link reaching the
// node is replaced by one link from the new parent port. Links leaving the node are kept.
export const playbookMoveNode = async (
  context: AuthContext,
  user: AuthUser,
  id: string,
  nodeId: string,
  parentNodeId: string,
  parentPortId: string,
) => {
  await checkEnterpriseEdition(context);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition ?? '{}') as ComponentDefinition;
  definition.nodes = definition.nodes ?? [];
  definition.links = definition.links ?? [];
  const node = definition.nodes.find((n) => n.id === nodeId);
  if (!node) {
    throw FunctionalError('Playbook node not found', { node_id: nodeId });
  }
  if (PLAYBOOK_COMPONENTS[node.component_id]?.is_entry_point) {
    throw FunctionalError('Playbook entry point cannot have a parent', { node_id: nodeId });
  }
  assertOutPort(definition, parentNodeId, parentPortId);
  if (parentNodeId === nodeId) {
    throw FunctionalError('Playbook links cannot form a cycle', { node_id: nodeId });
  }
  const linkId = uuidv4();
  definition.links = [
    ...definition.links.filter((l) => l.to.id !== nodeId),
    { id: linkId, from: { id: parentNodeId, port: parentPortId }, to: { id: nodeId } },
  ];
  await writeRewiredDefinition(context, user, id, definition);
  return linkId;
};

export const playbookDeleteLink = async (context: AuthContext, user: AuthUser, id: string, linkId: string) => {
  await checkEnterpriseEdition(context);
  const playbook = await findById(context, user, id);
  const definition = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const linkToDelete = definition.links.find((n) => n.id === linkId);
  definition.links = definition.links.filter((n) => n.id !== linkId);
  // A link is refused when it is the last one reaching its target: the node
  // would become a second root. Deleting the node removes it with its subtree.
  if (linkToDelete && !definition.links.some((n) => n.to.id === linkToDelete.to.id)) {
    throw FunctionalError('Playbook link cannot be deleted: its target node would be left without a parent, delete the node instead', {
      link_id: linkId,
      node_id: linkToDelete.to.id,
    });
  }
  assertPlaybookDefinitionIsValid(definition);
  const patch: any = { playbook_definition: JSON.stringify(definition) };
  const { element: updatedElem } = await patchAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, patch);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user);
};

export type PlaybookCreationType = {
  name: string;
  description?: string | null;
  playbook_start?: string;
  playbook_running?: boolean;
  playbook_mode?: string;
  playbook_definition?: string;
};
const createPlaybook = async (context: AuthContext, user: AuthUser, playbookCreationInput: PlaybookCreationType) => {
  await checkEnterpriseEdition(context);
  const created = await createEntity(context, user, playbookCreationInput, ENTITY_TYPE_PLAYBOOK);
  const playbookId = created.internal_id;
  await registerConnectorQueues(playbookId, `Playbook ${playbookId} queue`, 'internal', 'playbook');
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].ADDED_TOPIC, created, user);
};

export const playbookAdd = async (context: AuthContext, user: AuthUser, input: PlaybookAddInput) => {
  const playbook_definition = JSON.stringify({ nodes: [], links: [] });
  const fullPlaybookInput = { ...input, playbook_definition, playbook_running: false };
  return createPlaybook(context, user, fullPlaybookInput);
};

export const playbookDelete = async (context: AuthContext, user: AuthUser, playbookId: string) => {
  await checkEnterpriseEdition(context);
  const element = await deleteElementById(context, user, playbookId, ENTITY_TYPE_PLAYBOOK);
  await unregisterConnector(playbookId);
  await deleteAllPlaybookExecutions(playbookId);
  await deletePlaybookSkippedEvents(playbookId);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].DELETE_TOPIC, element, user).then(() => playbookId);
};

export const playbookEdit = async (context: AuthContext, user: AuthUser, id: string, input: EditInput[]) => {
  await checkEnterpriseEdition(context);
  // The editor sets the definition through the granular node mutations, never
  // through playbookFieldPatch, but the field patch is exposed on the API and
  // could be used to persist a whole definition directly. Re-validate the
  // run_as guardrail on any such crafted call so it cannot be bypassed.
  // every definition of the patch is checked for the user: the last one is the one stored
  input.filter((editInput) => editInput.key === 'playbook_definition')
    .forEach((editInput) => assertPlaybookDefinitionStringIsValid(editInput.value?.[0], user));
  // the creator and run_as guardrails as well: a benign definition first must not hide a disallowed one after it
  for (const editInput of input.filter((item) => item.key === 'playbook_definition')) {
    assertDefinitionCreatorActionsAllowed(user, editInput.value?.[0]);
    await assertDefinitionRunAsAllowed(context, user, editInput.value?.[0]);
  }
  const { element: updatedElem } = await updateAttribute(context, user, id, ENTITY_TYPE_PLAYBOOK, input);
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, updatedElem, user);
};

export const playbookExport = async (playbook: BasicStoreEntityPlaybook) => {
  const { name, description, playbook_mode, playbook_start, playbook_definition } = playbook;
  return JSON.stringify({
    openCTI_version: pjson.version,
    type: 'playbook',
    configuration: {
      name,
      description,
      playbook_mode,
      playbook_start,
      playbook_definition,
    },
  });
};

export const playbookImport = async (context: AuthContext, user: AuthUser, file: Promise<FileHandle>) => {
  const parsedData = await extractContentFrom(file);
  // check platform version compatibility
  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_COMPATIBLE_VERSION)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_COMPATIBLE_VERSION}`,
      { reason: parsedData.openCTI_version },
    );
  }
  if (parsedData.type !== 'playbook') {
    throw FunctionalError('Invalid import type, must be playbook', { type: parsedData.type });
  }
  const config = parsedData.configuration;
  // Checked before the scope migration, which parses the definition and each
  // node configuration of an older export: a malformed one would otherwise
  // reach the user as a raw SyntaxError. The migration and the run_as reset
  // below only rewrite node configurations, so the result stays valid.
  assertPlaybookDefinitionStringIsValid(config.playbook_definition, user);
  assertDefinitionCreatorActionsAllowed(user, config.playbook_definition);
  const updatedPlaybookDefinition = updateImportedPlaybookDefinitionScope(config.playbook_definition, parsedData.openCTI_version);
  // Imported definitions carry user ids from another platform; reset any
  // disallowed AI-agent run_as to the importing user so the import cannot set
  // up an impersonation, without hard-failing on now-unknown foreign ids.
  config.playbook_definition = await sanitizeDefinitionRunAs(context, user, updatedPlaybookDefinition);

  const importData = {
    name: config.name,
    description: config.description,
    playbook_start: config.playbook_start,
    playbook_running: false,
    playbook_mode: config.playbook_mode,
    playbook_definition: config.playbook_definition,
  };
  const importPlaybook = await playbookAddFromImport(context, user, importData);
  return importPlaybook.id;
};

export const playbookAddFromImport = async (context: AuthContext, user: AuthUser, input: PlaybookCreationType) => {
  const importPlaybook = await createPlaybook(context, user, input);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'extended',
    message: `import ${importPlaybook.name} playbook`,
    context_data: {
      id: importPlaybook.id,
      entity_type: ENTITY_TYPE_PLAYBOOK,
      input: importPlaybook,
    },
  });
  return importPlaybook;
};

export const playbookDuplicate = async (context: AuthContext, user: AuthUser, id: string) => {
  const playbook = await findById(context, user, id);
  // The source may run an AI-agent node as another (real) user; reset any
  // disallowed run_as to the user performing the duplication so the copy
  // cannot be used to keep impersonating that user.
  const playbook_definition = (await sanitizeDefinitionRunAs(context, user, playbook.playbook_definition)) ?? undefined;
  // the copy runs as the duplicating user: its filters are checked as for a definition written by this user
  assertPlaybookDefinitionStringIsValid(playbook_definition, user);
  assertDefinitionCreatorActionsAllowed(user, playbook_definition);
  const newPlaybook = {
    name: `${playbook.name} - copy`,
    description: playbook.description,
    playbook_running: false,
    playbook_start: playbook.playbook_start,
    playbook_mode: playbook.playbook_mode as string,
    playbook_definition,
  };
  const importPlaybook = await createPlaybook(context, user, newPlaybook);
  const importPlaybookId = importPlaybook.id;
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'extended',
    message: `duplicate ${importPlaybook.name} playbook`,
    context_data: {
      id: importPlaybookId,
      entity_type: ENTITY_TYPE_PLAYBOOK,
      input: importPlaybook,
    },
  });
  return importPlaybookId;
};
