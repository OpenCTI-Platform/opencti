import { APIRequestContext, PlaywrightWorkerArgs } from '@playwright/test';
import { expect } from '../fixtures/baseFixtures';
import { executeGraphql } from './query-utils';
import { loginApi, Persona } from './threatAdvisory.data';

type Playwright = PlaywrightWorkerArgs['playwright'];

/**
 * GraphQL fixtures for the workflow e2e specs: each spec builds its own workflow on its own entity
 * type in `beforeAll` and removes it in `afterAll`, so the specs never depend on each other. A spec
 * that replaces a workflow puts the previous one back (`snapshotWorkflow`); a migration spec refuses
 * to start on a type that has one (`expectNoWorkflow`). Publishing still re-syncs the `order` of the
 * legacy statuses, which is not restored: prefer a throwaway platform.
 */

export interface WorkflowAction {
  type: string;
  params?: Record<string, unknown>;
}

export interface WorkflowState {
  statusId: string;
  onEnter?: WorkflowAction[];
  onExit?: WorkflowAction[];
}

export interface WorkflowTransition {
  from: string;
  to: string;
  event: string;
  comment?: 'required' | 'optional';
  closingReason?: 'required' | 'optional';
  conditions?: { filters: unknown };
}

export interface WorkflowDefinition {
  id: string;
  name: string;
  initialState: string;
  states: WorkflowState[];
  transitions: WorkflowTransition[];
}

interface Named { id: string; name: string }
interface Connection<T> { edges: { node: T }[] }

const byName = (items: Named[], names: string[], kind: string) => {
  return Object.fromEntries(names.map((name) => {
    const item = items.find((candidate) => candidate.name === name);
    if (!item) throw new Error(`${kind} "${name}" not found`);
    return [name, item.id];
  }));
};

/** Status template ids are generated per platform: the specs look them up by name. */
export const getStatusTemplateIds = async <N extends string>(request: APIRequestContext, names: N[]): Promise<Record<N, string>> => {
  const { statusTemplates } = await executeGraphql<{ statusTemplates: Connection<Named> }>(
    request,
    'Read status templates',
    'query FixtureStatusTemplates { statusTemplates(first: 500) { edges { node { id name } } } }',
  );
  return byName(statusTemplates.edges.map(({ node }) => node), names, 'Status template') as Record<N, string>;
};

export const getGroupIds = async <N extends string>(request: APIRequestContext, names: N[]): Promise<Record<N, string>> => {
  const { groups } = await executeGraphql<{ groups: Connection<Named> }>(
    request,
    'Read groups',
    'query FixtureGroups { groups(first: 500) { edges { node { id name } } } }',
  );
  return byName(groups.edges.map(({ node }) => node), names, 'Group') as Record<N, string>;
};

/** A condition that lets only the members of `groupId` fire the transition. */
export const inGroupCondition = (groupId: string) => ({
  filters: {
    mode: 'and',
    filters: [{ key: 'workflow_group', operator: 'eq', values: [groupId], mode: 'or' }],
    filterGroups: [],
  },
});

export const setAndPublishWorkflow = async (request: APIRequestContext, entityType: string, definition: WorkflowDefinition) => {
  await executeGraphql(
    request,
    `Set the ${entityType} workflow`,
    'mutation FixtureWorkflowSet($entityType: String!, $definition: String!) { workflowDefinitionSet(entityType: $entityType, definition: $definition) { id } }',
    { entityType, definition: JSON.stringify(definition) },
  );
  await executeGraphql(
    request,
    `Publish the ${entityType} workflow`,
    'mutation FixtureWorkflowPublish($entityType: String!) { workflowDefinitionPublish(entityType: $entityType) { id } }',
    { entityType },
  );
};

/** Removes the workflow definition: the entity type goes back to its legacy statuses. */
export const deleteWorkflow = (request: APIRequestContext, entityType: string, scope?: WorkflowScope) => executeGraphql(
  request,
  `Delete the ${entityType} workflow`,
  'mutation FixtureWorkflowDelete($entityType: String!, $scope: StatusScope) { workflowDefinitionDelete(entityType: $entityType, scope: $scope) { id } }',
  { entityType, scope },
);

export type WorkflowScope = 'GLOBAL' | 'REQUEST_ACCESS';

/** Drops the `null` fields of the read definition: the definition input leaves them out. */
const withoutNulls = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(withoutNulls);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== null).map(([k, v]) => [k, withoutNulls(v)]));
  }
  return value;
};

/** The published workflow of `entityType` (in `scope`), as a definition input, or `null` if it has none. */
export const readPublishedWorkflow = async (request: APIRequestContext, entityType: string, scope?: WorkflowScope) => {
  const actions = 'type params';
  const { workflowDefinition } = await executeGraphql<{ workflowDefinition: (WorkflowDefinition & { published: boolean }) | null }>(
    request,
    `Read the ${entityType} workflow`,
    `query FixtureWorkflowDefinition($entityType: String!, $scope: StatusScope) {
      workflowDefinition(entityType: $entityType, scope: $scope) {
        id name published initialState
        states { statusId workflowStatusId order onEnter { ${actions} } onExit { ${actions} } requestAccessOutcome }
        transitions { from to event asyncActions { ${actions} } syncActions { ${actions} } conditions comment closingReason }
      }
    }`,
    { entityType, scope },
  );
  if (!workflowDefinition?.published) return null;
  const { published: _, ...definition } = workflowDefinition;
  return withoutNulls(definition) as WorkflowDefinition;
};

/**
 * An upgraded platform already has a published workflow on the standard types (startup migration).
 * Take a snapshot before a spec sets its own, and call the returned function in `afterAll`: it
 * deletes the spec's workflow and sets and publishes the previous one back, if there was one.
 */
export const snapshotWorkflow = async (request: APIRequestContext, entityType: string, scope?: WorkflowScope) => {
  const previous = await readPublishedWorkflow(request, entityType, scope);
  return async () => {
    await deleteWorkflow(request, entityType, scope).catch(() => undefined);
    if (!previous) return;
    await executeGraphql(
      request,
      `Restore the ${entityType} workflow`,
      'mutation FixtureWorkflowRestore($entityType: String!, $definition: String!, $scope: StatusScope) { workflowDefinitionSet(entityType: $entityType, definition: $definition, scope: $scope) { id } }',
      { entityType, definition: JSON.stringify(previous), scope },
    );
    await executeGraphql(
      request,
      `Publish the restored ${entityType} workflow`,
      'mutation FixtureWorkflowRestorePublish($entityType: String!, $scope: StatusScope) { workflowDefinitionPublish(entityType: $entityType, scope: $scope) { id } }',
      { entityType, scope },
    );
  };
};

/**
 * A migration spec needs a type without a workflow: the migrate refuses to replace a published one.
 * Fails fast instead of deleting a workflow the spec did not create.
 */
export const expectNoWorkflow = async (request: APIRequestContext, entityType: string, scope?: WorkflowScope) => {
  if (await readPublishedWorkflow(request, entityType, scope)) {
    throw new Error(`${entityType}${scope ? ` (${scope})` : ''} already has a published workflow: this spec migrates the legacy statuses and needs none. `
      + 'Delete it (workflowDefinitionDelete) on a throwaway platform, or run the spec on a fresh one.');
  }
};

export interface WorkflowInstanceSnapshot {
  currentStatus: { template: { name: string } } | null;
  allowedTransitions: { event: string }[];
  lastHistoryEntry: { comment: string | null } | null;
}

export interface EntityWorkflowSnapshot {
  id: string;
  x_opencti_closing_reason: string | null;
  authorized_members: { member_id: string; access_right: string }[] | null;
  workflowInstance: WorkflowInstanceSnapshot | null;
}

/** The workflow state of any Stix domain object, read as the admin. */
export const readEntityWorkflow = async (request: APIRequestContext, id: string) => {
  const { stixDomainObject } = await executeGraphql<{ stixDomainObject: EntityWorkflowSnapshot }>(
    request,
    'Read the entity workflow',
    `query FixtureEntityWorkflow($id: String!) {
      stixDomainObject(id: $id) {
        id
        x_opencti_closing_reason
        ... on Grouping { authorized_members { member_id access_right } }
        workflowInstance {
          currentStatus { template { name } }
          allowedTransitions { event }
          lastHistoryEntry { comment }
        }
      }
    }`,
    { id },
  );
  return stixDomainObject;
};

export const statusNameOf = (entity: EntityWorkflowSnapshot) => entity.workflowInstance?.currentStatus?.template.name ?? null;

export const createGrouping = async (request: APIRequestContext, name: string) => {
  const { groupingAdd } = await executeGraphql<{ groupingAdd: { id: string } }>(
    request,
    'Create a grouping',
    'mutation FixtureGroupingAdd($input: GroupingAddInput!) { groupingAdd(input: $input) { id } }',
    { input: { name, context: 'suspicious-activity' } },
  );
  return groupingAdd.id;
};

export const deleteGrouping = (request: APIRequestContext, id: string) => executeGraphql(
  request,
  'Delete a grouping',
  'mutation FixtureGroupingDelete($id: ID!) { groupingDelete(id: $id) }',
  { id },
);

export const createCaseIncident = async (request: APIRequestContext, name: string) => {
  const { caseIncidentAdd } = await executeGraphql<{ caseIncidentAdd: { id: string } }>(
    request,
    'Create an incident response',
    'mutation FixtureCaseIncidentAdd($input: CaseIncidentAddInput!) { caseIncidentAdd(input: $input) { id } }',
    { input: { name } },
  );
  return caseIncidentAdd.id;
};

export const deleteCaseIncident = (request: APIRequestContext, id: string) => executeGraphql(
  request,
  'Delete an incident response',
  'mutation FixtureCaseIncidentDelete($id: ID!) { caseIncidentDelete(id: $id) }',
  { id },
);

/** Fires a transition as the admin (the API session of `request`): only for transitions without a condition. */
export const triggerWorkflowEvent = async (request: APIRequestContext, entityId: string, eventName: string, comment?: string) => {
  const { triggerWorkflowEvent: result } = await executeGraphql<{ triggerWorkflowEvent: { success: boolean; reason: string | null } }>(
    request,
    `Trigger "${eventName}"`,
    'mutation FixtureTrigger($entityId: String!, $eventName: String!, $comment: String) { triggerWorkflowEvent(entityId: $entityId, eventName: $eventName, comment: $comment) { success reason } }',
    { entityId, eventName, comment },
  );
  if (!result.success) throw new Error(`Trigger "${eventName}" failed: ${result.reason}`);
};

/** Fires a transition in an API session of the persona's own, for the transitions a group condition restricts. */
export const triggerWorkflowEventAs = async (playwright: Playwright, baseURL: string, persona: Persona, entityId: string, eventName: string, comment?: string) => {
  const api = await loginApi(playwright, baseURL, persona);
  try {
    await triggerWorkflowEvent(api, entityId, eventName, comment);
  } finally {
    await api.dispose();
  }
};

/** A transition and its actions run in the background: waits for the entity to reach `statusName`. */
export const waitForStatus = (request: APIRequestContext, id: string, statusName: string) => expect.poll(
  async () => statusNameOf(await readEntityWorkflow(request, id)),
  { message: `Expected the entity to reach the status ${statusName}`, timeout: 60000, intervals: [1000] },
).toBe(statusName);

type StatusNode = { id: string; type: string; template: { name: string } | null };

/** Every status of `entityType`, page after page. */
const getStatuses = async (request: APIRequestContext, entityType: string) => {
  const nodes: StatusNode[] = [];
  let after: string | null = null;
  do {
    const { statuses }: { statuses: Connection<StatusNode> & { pageInfo: { endCursor: string | null; hasNextPage: boolean } } } = await executeGraphql(
      request,
      'Read statuses',
      `query FixtureStatuses($after: ID) {
        statuses(first: 500, after: $after) { pageInfo { endCursor hasNextPage } edges { node { id type template { name } } } }
      }`,
      { after },
    );
    nodes.push(...statuses.edges.map(({ node }) => node));
    after = statuses.pageInfo.hasNextPage ? statuses.pageInfo.endCursor : null;
  } while (after);
  return nodes.filter((node) => node.type === entityType);
};

/** The legacy status (before any workflow) of `entityType` that uses the template `templateName`. */
export const getLegacyStatusId = async (request: APIRequestContext, entityType: string, templateName: string) => {
  const status = (await getStatuses(request, entityType)).find((node) => node.template?.name === templateName);
  if (!status) throw new Error(`No legacy ${templateName} status for ${entityType}`);
  return status.id;
};

/**
 * Publishing a workflow creates the `Status` records its states need, and deleting the workflow
 * keeps them. Take a snapshot before publishing, and call the returned function after the
 * workflow and the test entities are deleted: it removes the statuses the workflow added.
 */
export const snapshotStatuses = async (request: APIRequestContext, entityType: string) => {
  const before = new Set((await getStatuses(request, entityType)).map(({ id }) => id));
  return async () => {
    const added = (await getStatuses(request, entityType)).filter(({ id }) => !before.has(id));
    const failed: string[] = [];
    for (const { id } of added) {
      await executeGraphql(
        request,
        `Delete a ${entityType} status`,
        'mutation FixtureStatusDelete($entityType: ID!, $statusId: String!) { subTypeEdit(id: $entityType) { statusDelete(statusId: $statusId) { id } } }',
        { entityType, statusId: id },
      ).catch((error) => {
        // Callers swallow the restore's error: say which status stays behind, and keep deleting the others.
        console.warn(`Could not delete the ${entityType} status ${id}: ${error}`);
        failed.push(id);
      });
    }
    if (failed.length > 0) throw new Error(`${failed.length} ${entityType} status(es) left behind: ${failed.join(', ')}`);
  };
};

export const createReport = async (request: APIRequestContext, name: string, statusId?: string) => {
  const { reportAdd } = await executeGraphql<{ reportAdd: { id: string } }>(
    request,
    'Create a report',
    'mutation FixtureReportAdd($input: ReportAddInput!) { reportAdd(input: $input) { id } }',
    { input: { name, published: new Date().toISOString(), x_opencti_workflow_id: statusId } },
  );
  return reportAdd.id;
};

export const deleteReport = (request: APIRequestContext, id: string) => executeGraphql(
  request,
  'Delete a report',
  'mutation FixtureReportDelete($id: ID!) { reportEdit(id: $id) { delete } }',
  { id },
);
