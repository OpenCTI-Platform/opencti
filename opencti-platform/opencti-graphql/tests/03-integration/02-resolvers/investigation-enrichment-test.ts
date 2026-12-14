import { afterAll, beforeAll, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import gql from 'graphql-tag';
import * as rabbitmq from '../../../src/modules/connector/connector-rabbitmq';
import { ADMIN_USER, getAuthUser, getUserIdByEmail, testContext, USER_CONNECTOR, USER_DISINFORMATION_ANALYST, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { connectorDelete, registerConnector } from '../../../src/modules/connector/connector-domain';
import { askElementEnrichmentForConnectors } from '../../../src/domain/stixCoreObject';
import { addIntrusionSet } from '../../../src/domain/intrusionSet';
import { deleteElementById, mergeEntities, patchAttribute } from '../../../src/database/middleware';
import { deleteWork, loadWorkById, reportExpectation, updateExpectationsNumber, updateProcessedTime } from '../../../src/domain/work';
import { editWorkInvestigationStatus } from '../../../src/modules/workspace/investigation-enrichment';
import { resetCacheForEntity } from '../../../src/database/cache';
import { ENTITY_TYPE_CONNECTOR, ENTITY_TYPE_WORK } from '../../../src/schema/internalObject';
import { elBulk, elDeleteInstances, elUpdate, ES_DEFAULT_PAGINATION, ES_MAX_PAGINATION } from '../../../src/database/engine';
import { INDEX_HISTORY } from '../../../src/database/utils';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { addMalware } from '../../../src/domain/malware';
import { addStixCoreRelationship } from '../../../src/domain/stixCoreRelationship';
import { ConnectorType } from '../../../src/generated/graphql';
import { buildWorkerContext } from '../../utils/workContextHelper';
import { addOrganization } from '../../../src/modules/organization/organization-domain';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { buildEnrichmentCompletion } from '../../../src/database/work-touched-elements';

const TLP_RED = 'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed';
const INV_CONNECTOR_A = 'cc6d8f3a-1b2c-4d5e-8f90-111111111111';
const INV_CONNECTOR_B = 'cc6d8f3a-1b2c-4d5e-8f90-222222222222';

const CREATE_WORKSPACE = gql`mutation WorkspaceAdd($input: WorkspaceAddInput!) { workspaceAdd(input: $input) { id } }`;
const DELETE_WORKSPACE = gql`mutation workspaceDelete($id: ID!) { workspaceDelete(id: $id) }`;
const ADD_TO_INVESTIGATION = gql`
  mutation AddToInvestigation($id: ID!, $input: [EditInput!]!) { workspaceFieldPatch(id: $id, input: $input) { id } }
`;
const UPDATE_MEMBERS = gql`
  mutation workspaceEditAuthorizedMembers($id: ID!, $input: [MemberAccessInput!]!) {
    workspaceEditAuthorizedMembers(id: $id, input: $input) { id }
  }
`;
const ASK_ENRICHMENT = gql`
  mutation AskEnrichment($id: ID!, $connectorId: ID!, $investigationId: ID) {
    stixCoreObjectEdit(id: $id) { askEnrichment(connectorId: $connectorId, investigationId: $investigationId) { id } }
  }
`;

describe('Enrichments linked to an investigation', () => {
  let pushToConnector: MockInstance;
  let analyst: any;
  let enriched: any;
  let editableInvestigationId: string;
  let viewOnlyInvestigationId: string;
  let dashboardId: string;
  const workIds: string[] = [];

  /**
   * Create a workspace as admin and optionally share it with the analyst user using the given access right.
   */
  const createWorkspace = async (type: string, name: string, analystRight?: string) => {
    const result = await queryAsAdmin({ query: CREATE_WORKSPACE, variables: { input: { type, name } } });
    const id = result.data?.workspaceAdd.id;
    if (analystRight) {
      await queryAsAdmin({
        query: UPDATE_MEMBERS,
        variables: { id, input: [{ id: ADMIN_USER.id, access_right: 'admin' }, { id: analyst.id, access_right: analystRight }] },
      });
    }
    return id;
  };

  /**
   * Add the given entities to the graph of an investigation, as admin.
   */
  const addToInvestigation = async (investigationId: string, entityIds: string[]) => {
    await queryAsAdminWithSuccess({
      query: ADD_TO_INVESTIGATION,
      variables: { id: investigationId, input: [{ key: 'investigated_entities_ids', operation: 'add', value: entityIds }] },
    });
  };

  beforeAll(async () => {
    analyst = await getAuthUser(await getUserIdByEmail(USER_DISINFORMATION_ANALYST.email));
    for (const [id, name] of [[INV_CONNECTOR_A, 'Investigation enrichment A'], [INV_CONNECTOR_B, 'Investigation enrichment B']]) {
      await registerConnector(testContext, ADMIN_USER, { id, name, type: ConnectorType.InternalEnrichment, scope: [ENTITY_TYPE_INTRUSION_SET], auto: false }, { active: true });
    }
    resetCacheForEntity(ENTITY_TYPE_CONNECTOR);
    enriched = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation enriched ${Date.now()}` });
    editableInvestigationId = await createWorkspace('investigation', 'Enrichment investigation (edit)', 'edit');
    viewOnlyInvestigationId = await createWorkspace('investigation', 'Enrichment investigation (view)', 'view');
    dashboardId = await createWorkspace('dashboard', 'Enrichment dashboard');
  });

  beforeEach(() => {
    pushToConnector = vi.spyOn(rabbitmq, 'pushToConnector').mockResolvedValue(undefined as never);
    return () => {
      vi.restoreAllMocks();
    };
  });

  afterAll(async () => {
    for (const id of workIds) {
      await deleteWork(testContext, ADMIN_USER, id).catch(() => {});
    }
    for (const id of [editableInvestigationId, viewOnlyInvestigationId, dashboardId]) {
      await queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id } });
    }
    await deleteElementById(testContext, ADMIN_USER, enriched.id, ENTITY_TYPE_INTRUSION_SET);
    await connectorDelete(testContext, ADMIN_USER, INV_CONNECTOR_A);
    await connectorDelete(testContext, ADMIN_USER, INV_CONNECTOR_B);
    resetCacheForEntity(ENTITY_TYPE_CONNECTOR);
  });

  it('should tag every work created by askEnrichments', async () => {
    const connectorIds = [INV_CONNECTOR_A, INV_CONNECTOR_B];
    const works: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, connectorIds, { investigationId: editableInvestigationId });
    workIds.push(...works.map((w: any) => w.id));
    expect(works).toHaveLength(2);
    for (const work of works) {
      const stored: any = await loadWorkById(testContext, ADMIN_USER, work.id);
      expect(stored.investigation_id).toEqual(editableInvestigationId);
    }
  });

  it('should tag the work through the GraphQL argument', async () => {
    const result = await queryAsAdminWithSuccess({
      query: ASK_ENRICHMENT,
      variables: { id: enriched.id, connectorId: INV_CONNECTOR_A, investigationId: editableInvestigationId },
    });
    const workId = result.data?.stixCoreObjectEdit.askEnrichment.id;
    workIds.push(workId);
    expect(((await loadWorkById(testContext, ADMIN_USER, workId)) as any).investigation_id).toEqual(editableInvestigationId);
  });

  it('should refuse a workspace that is not an investigation', async () => {
    await expect(askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: dashboardId }))
      .rejects.toThrow('Investigation not found');
    expect(pushToConnector).not.toHaveBeenCalled();
  });

  it('should refuse an unknown investigation', async () => {
    await expect(askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: 'unknown-investigation' }))
      .rejects.toThrow('Investigation not found');
  });

  it('should refuse a view-only member', async () => {
    await expect(askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: viewOnlyInvestigationId }))
      .rejects.toThrow('You are not allowed to do this.');
    expect(pushToConnector).not.toHaveBeenCalled();
  });

  it('should refuse a user without the investigation update capability', async () => {
    const withoutInvestigation = { ...analyst, capabilities: analyst.capabilities.filter((c: any) => !c.name.startsWith('INVESTIGATION')) };
    await expect(askElementEnrichmentForConnectors(testContext, withoutInvestigation, enriched.id, [INV_CONNECTOR_A], { investigationId: editableInvestigationId }))
      .rejects.toThrow('You are not allowed to do this.');
  });

  it('should ignore an empty investigation id', async () => {
    const works: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: '' });
    workIds.push(works[0].id);
    expect(((await loadWorkById(testContext, ADMIN_USER, works[0].id)) as any).investigation_id).toBeUndefined();
  });

  it('should refuse a connector that is not an enrichment connector', async () => {
    const importConnectorId = 'cc6d8f3a-1b2c-4d5e-8f90-333333333333';
    await registerConnector(
      testContext,
      ADMIN_USER,
      { id: importConnectorId, name: 'Investigation import connector', type: ConnectorType.ExternalImport, scope: [] },
      { active: true },
    );
    resetCacheForEntity(ENTITY_TYPE_CONNECTOR);

    try {
      await expect(askElementEnrichmentForConnectors(
        testContext,
        analyst,
        enriched.id,
        [INV_CONNECTOR_A, importConnectorId],
        { investigationId: editableInvestigationId },
      )).rejects.toThrow('Only enrichment connectors can enrich an element');
      expect(pushToConnector).not.toHaveBeenCalled();
    } finally {
      await connectorDelete(testContext, ADMIN_USER, importConnectorId);
      resetCacheForEntity(ENTITY_TYPE_CONNECTOR);
    }
  });

  it('should refuse a deleted investigation', async () => {
    const deletedId = await createWorkspace('investigation', 'Enrichment investigation (deleted)', 'edit');
    await queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id: deletedId } });
    await expect(askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: deletedId }))
      .rejects.toThrow('Investigation not found');
    expect(pushToConnector).not.toHaveBeenCalled();
  });

  describe('enrichment connectors', () => {
    const ENRICHMENT_CONNECTORS = gql`query EnrichmentConnectors($type: String!) { enrichmentConnectors(type: $type) { id } }`;

    it('should let a user with the enrichment capability but without MODULES list them', async () => {
      expect(analyst.capabilities.some((c: any) => c.name.startsWith('MODULES'))).toBe(false);
      const result = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, { query: ENRICHMENT_CONNECTORS, variables: { type: ENTITY_TYPE_INTRUSION_SET } });
      expect(Array.isArray(result.data?.enrichmentConnectors)).toBe(true);
    });

    it('should refuse a user without the enrichment capability nor MODULES', async () => {
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: ENRICHMENT_CONNECTORS, variables: { type: ENTITY_TYPE_INTRUSION_SET } });
    });
  });

  describe('bulk enrichment task', () => {
    const LIST_TASK_ADD = gql`mutation listTaskAdd($input: ListTaskAddInput!) { listTaskAdd(input: $input) { id } }`;

    /**
     * Build the input of a bulk enrichment task on knowledge, linked to the given investigation.
     */
    const taskInput = (investigationId: string) => ({
      description: 'Bulk enrichment for investigation',
      ids: [],
      scope: 'KNOWLEDGE',
      actions: [{ type: 'ENRICHMENT', context: { values: [INV_CONNECTOR_A], options: { investigationId } } }],
    });

    it('should accept an editor of the investigation with the enrichment capability', async () => {
      await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, { query: LIST_TASK_ADD, variables: { input: taskInput(editableInvestigationId) } });
    });

    it('should refuse a view-only member', async () => {
      await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST, { query: LIST_TASK_ADD, variables: { input: taskInput(viewOnlyInvestigationId) } });
    });

    it('should refuse a user without the enrichment capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: LIST_TASK_ADD, variables: { input: taskInput(editableInvestigationId) } });
    });
  });

  describe('retrieval', () => {
    const ENRICHMENT_WORKS = gql`
      query EnrichmentWorks($id: String!, $first: Int, $after: ID, $orderBy: WorksOrdering, $filters: FilterGroup, $entityIds: [String!]) {
        workspace(id: $id) {
          enrichmentWorks(first: $first, after: $after, orderBy: $orderBy, filters: $filters, entityIds: $entityIds) {
            edges { node { id status connector { id } } }
            pageInfo { hasNextPage endCursor globalCount }
          }
        }
      }
    `;
    const WORKS = gql`
      query Works($filters: FilterGroup) { works(first: 50, filters: $filters) { edges { node { id } } } }
    `;
    const WORK_EVENT_SOURCE = gql`
      query WorkEventSource($filters: FilterGroup) {
        works(first: 50, filters: $filters) {
          edges { node { id eventSource { ... on IntrusionSet { id name } } } }
        }
      }
    `;
    let otherInvestigationId: string;
    const tagged: string[] = [];
    // Dedicated to single tests, so that the expectations on otherInvestigationId stay unchanged
    const dedicatedInvestigationIds: string[] = [];
    const dedicatedIntrusionSetIds: string[] = [];

    beforeAll(async () => {
      otherInvestigationId = await createWorkspace('investigation', 'Other enrichment investigation', 'edit');
      await addToInvestigation(otherInvestigationId, [enriched.id]);
      const fromA: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: otherInvestigationId });
      const fromB: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_B], { investigationId: otherInvestigationId });
      const another: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: otherInvestigationId });
      tagged.push(fromA[0].id, fromB[0].id, another[0].id);
      workIds.push(...tagged);
      // Complete the first work only
      await updateExpectationsNumber(testContext, ADMIN_USER, fromA[0].id, 1);
      await reportExpectation(testContext, ADMIN_USER, fromA[0].id);
    });

    afterAll(async () => {
      for (const id of [otherInvestigationId, ...dedicatedInvestigationIds]) {
        await queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id } });
      }
      for (const id of dedicatedIntrusionSetIds) {
        await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_INTRUSION_SET);
      }
    });

    /**
     * List the ids of the enrichment works of an investigation, as admin or as the given user.
     */
    const listEnrichmentWorkIds = async (investigationId: string, asUser?: typeof USER_DISINFORMATION_ANALYST) => {
      const query = { query: ENRICHMENT_WORKS, variables: { id: investigationId, first: 50 } };
      const result = asUser ? await queryAsUserWithSuccess(asUser, query) : await queryAsAdminWithSuccess(query);
      return result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id).sort();
    };

    it('should list the works of the investigation from the works query', async () => {
      const filters = { mode: 'and', filters: [{ key: 'investigation_id', values: [otherInvestigationId] }], filterGroups: [] };
      const result = await queryAsAdminWithSuccess({ query: WORKS, variables: { filters } });
      expect(result.data?.works.edges.map((e: any) => e.node.id).sort()).toEqual([...tagged].sort());
    });

    it('should list the works of the investigation from the workspace', async () => {
      const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 50 } });
      expect(result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id).sort()).toEqual([...tagged].sort());
    });

    it('should combine caller filters with the investigation', async () => {
      const filters = {
        mode: 'and',
        filters: [{ key: 'status', values: ['complete'] }, { key: 'connector_id', values: [INV_CONNECTOR_A] }],
        filterGroups: [],
      };
      const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 50, filters } });
      expect(result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id)).toEqual([tagged[0]]);
    });

    it('should let a reader of the investigation without the MODULES capability list its works', async () => {
      // The analyst (anais) has no MODULES capability, so the root works query is forbidden to this user
      expect(analyst.capabilities.some((c: any) => c.name.startsWith('MODULES'))).toBe(false);
      await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST, { query: WORKS, variables: { filters: undefined } });
      const result = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, { query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 50 } });
      expect(result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id).sort()).toEqual([...tagged].sort());
    });

    it('should keep the investigation filter when the caller uses an OR group', async () => {
      const filters = {
        mode: 'or',
        filters: [{ key: 'investigation_id', values: [editableInvestigationId] }, { key: 'status', values: ['complete'] }],
        filterGroups: [],
      };
      const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 50, filters } });
      expect(result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id)).toEqual([tagged[0]]);
    });

    it('should never return works of another investigation', async () => {
      const filters = { mode: 'and', filters: [{ key: 'investigation_id', values: [editableInvestigationId] }], filterGroups: [] };
      const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 50, filters } });
      expect(result.data?.workspace.enrichmentWorks.edges).toEqual([]);
    });

    it('should return an empty connection for a dashboard', async () => {
      const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: dashboardId, first: 50 } });
      expect(result.data?.workspace.enrichmentWorks.edges).toEqual([]);
    });

    it('should paginate every work exactly once', async () => {
      const page1 = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 2 } });
      const first = page1.data?.workspace.enrichmentWorks;
      expect(first.edges).toHaveLength(2);
      expect(first.pageInfo.hasNextPage).toBe(true);
      const page2 = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: otherInvestigationId, first: 2, after: first.pageInfo.endCursor } });
      const second = page2.data?.workspace.enrichmentWorks;
      const ids = [...first.edges, ...second.edges].map((e: any) => e.node.id);
      expect(new Set(ids).size).toBe(3);
      expect(ids.sort()).toEqual([...tagged].sort());
    });

    it('should ignore a work without a source', async () => {
      const investigationId = await createWorkspace('investigation', 'Enrichment investigation (work without source)', 'edit');
      dedicatedInvestigationIds.push(investigationId);
      await addToInvestigation(investigationId, [enriched.id]);
      const buildWork = (id: string, sourceId?: string) => ({
        internal_id: id,
        entity_type: ENTITY_TYPE_WORK,
        event_type: ConnectorType.InternalEnrichment,
        event_source_id: sourceId,
        connector_id: INV_CONNECTOR_A,
        investigation_id: investigationId,
        timestamp: new Date().toISOString(),
        status: 'complete',
        messages: [],
        errors: [],
      });
      const works: any[] = [buildWork('work_with_source', enriched.standard_id), buildWork('work_without_source')];
      await elBulk(testContext, { refresh: true, body: works.flatMap((work) => [{ index: { _index: INDEX_HISTORY, _id: work.internal_id } }, work]) });
      try {
        expect(await listEnrichmentWorkIds(investigationId)).toEqual(['work_with_source']);
      } finally {
        await elDeleteInstances(testContext, works.map((work) => ({ ...work, _index: INDEX_HISTORY })));
      }
    });

    /**
     * Read the event source of each work of an investigation from the works query, by work id.
     */
    const eventSourcesByWorkId = async (investigationId: string) => {
      const filters = { mode: 'and', filters: [{ key: 'investigation_id', values: [investigationId] }], filterGroups: [] };
      const result = await queryAsAdminWithSuccess({ query: WORK_EVENT_SOURCE, variables: { filters } });
      return Object.fromEntries(result.data?.works.edges.map((e: any) => [e.node.id, e.node.eventSource]));
    };

    describe('restricted to entities', () => {
      let investigationId: string;
      let other: any;
      let otherWorkId: string;
      const enrichedWorkIds: string[] = [];

      beforeAll(async () => {
        investigationId = await createWorkspace('investigation', 'Enrichment investigation (entities)', 'edit');
        dedicatedInvestigationIds.push(investigationId);
        other = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation other ${Date.now()}` });
        dedicatedIntrusionSetIds.push(other.id);
        await addToInvestigation(investigationId, [enriched.id, other.id]);
        // The work of the other entity is the oldest one: it comes last, behind those of the enriched entity
        const [otherWork]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, other.id, [INV_CONNECTOR_A], { investigationId });
        const enrichedWorks: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, enriched.id, [INV_CONNECTOR_A, INV_CONNECTOR_B], { investigationId });
        otherWorkId = otherWork.id;
        enrichedWorkIds.push(...enrichedWorks.map((w: any) => w.id));
        workIds.push(otherWorkId, ...enrichedWorkIds);
      });

      /**
       * List the ids of the enrichment works of the test investigation for the given entities.
       */
      const listWorkIdsOfEntities = async (entityIds: string[], first = 50) => {
        const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: investigationId, first, entityIds } });
        return result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id).sort();
      };

      it('should only list the works of the given entities', async () => {
        expect(await listWorkIdsOfEntities([other.id])).toEqual([otherWorkId]);
        expect(await listWorkIdsOfEntities([enriched.id])).toEqual([...enrichedWorkIds].sort());
        expect(await listWorkIdsOfEntities([enriched.id, other.id])).toEqual([otherWorkId, ...enrichedWorkIds].sort());
      });

      it('should restrict before the pagination', async () => {
        // Unrestricted to the other entity, the first page only holds a work of the enriched entity
        expect(await listWorkIdsOfEntities([enriched.id, other.id], 1)).not.toEqual([otherWorkId]);
        expect(await listWorkIdsOfEntities([other.id], 1)).toEqual([otherWorkId]);
      });

      it('should accept the standard id of an entity', async () => {
        expect(await listWorkIdsOfEntities([other.standard_id])).toEqual([otherWorkId]);
      });

      it('should only list the works of the entities of the investigation', async () => {
        const narrowId = await createWorkspace('investigation', 'Enrichment investigation (one entity)', 'edit');
        dedicatedInvestigationIds.push(narrowId);
        await addToInvestigation(narrowId, [enriched.id]);
        const [enrichedWork]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, enriched.id, [INV_CONNECTOR_A], { investigationId: narrowId });
        const [outsideWork]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, other.id, [INV_CONNECTOR_A], { investigationId: narrowId });
        workIds.push(enrichedWork.id, outsideWork.id);
        const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: narrowId, first: 50 } });
        const narrowWorks = result.data?.workspace.enrichmentWorks;
        expect(narrowWorks.edges.map((e: any) => e.node.id)).toEqual([enrichedWork.id]);
        expect(narrowWorks.pageInfo.globalCount).toBe(1);
        // Even when asked for, an entity outside of the investigation is ignored
        const outside = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: narrowId, first: 50, entityIds: [other.id] } });
        expect(outside.data?.workspace.enrichmentWorks.edges).toEqual([]);
      });

      it('should list no work when no given entity can be loaded', async () => {
        expect(await listWorkIdsOfEntities(['unknown-entity'])).toEqual([]);
        expect(await listWorkIdsOfEntities([])).toEqual([]);
      });

      describe('beyond a page of works', () => {
        let crowdedId: string;
        const crowdedWorks: any[] = [];

        beforeAll(async () => {
          crowdedId = await createWorkspace('investigation', 'Enrichment investigation (crowded)', 'edit');
          dedicatedInvestigationIds.push(crowdedId);
          await addToInvestigation(crowdedId, [enriched.id, other.id]);
          // More works than a page at one timestamp and status; the other entity's work sorts last by id
          const timestamp = new Date().toISOString();
          const buildWork = (id: string, sourceId: string) => ({
            internal_id: id,
            entity_type: ENTITY_TYPE_WORK,
            event_type: ConnectorType.InternalEnrichment,
            event_source_id: sourceId,
            connector_id: INV_CONNECTOR_A,
            investigation_id: crowdedId,
            investigation_status: 'TO_REVIEW',
            timestamp,
            status: 'complete',
            messages: [],
            errors: [],
          });
          crowdedWorks.push(
            ...Array.from({ length: ES_MAX_PAGINATION }, (_, i) => buildWork(`work_crowded_${i}`, enriched.standard_id)),
            buildWork('work_crowded_other', other.standard_id),
          );
          await elBulk(testContext, { refresh: true, body: crowdedWorks.flatMap((work) => [{ index: { _index: INDEX_HISTORY, _id: work.internal_id } }, work]) });
        });

        afterAll(async () => {
          await elDeleteInstances(testContext, crowdedWorks.map((work) => ({ ...work, _index: INDEX_HISTORY })));
        });

        /**
         * Read every work of the crowded investigation, page after page.
         */
        const pageAllWorkIds = async (orderBy?: string) => {
          const ids: string[] = [];
          let after: string | undefined;
          let hasNextPage = true;
          while (hasNextPage) {
            const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: crowdedId, first: ES_DEFAULT_PAGINATION, after, orderBy } });
            const connection = result.data?.workspace.enrichmentWorks;
            ids.push(...connection.edges.map((e: any) => e.node.id));
            hasNextPage = connection.pageInfo.hasNextPage;
            after = connection.pageInfo.endCursor;
          }
          return ids;
        };

        it('should find the works of an entity beyond the first page of works', async () => {
          const result = await queryAsAdminWithSuccess({ query: ENRICHMENT_WORKS, variables: { id: crowdedId, first: 10, entityIds: [other.id] } });
          expect(result.data?.workspace.enrichmentWorks.edges.map((e: any) => e.node.id)).toEqual(['work_crowded_other']);
        });

        it('should paginate every work exactly once despite equal timestamps', async () => {
          const ids = await pageAllWorkIds();
          expect(ids).toHaveLength(crowdedWorks.length);
          expect(new Set(ids).size).toBe(crowdedWorks.length);
        });

        it('should paginate every work exactly once in the order asked for', async () => {
          const ids = await pageAllWorkIds('status');
          expect(ids).toHaveLength(crowdedWorks.length);
          expect(new Set(ids).size).toBe(crowdedWorks.length);
        });
      });
    });

    it('should resolve the enriched entity of every work', async () => {
      const sources = await eventSourcesByWorkId(otherInvestigationId);
      expect(Object.keys(sources).sort()).toEqual([...tagged].sort());
      for (const workId of tagged) {
        expect(sources[workId]).toEqual({ id: enriched.id, name: enriched.name });
      }
    });

    it('should resolve the enriched entity after it was merged into another one', async () => {
      const investigationId = await createWorkspace('investigation', 'Enrichment investigation (merged entity)', 'edit');
      dedicatedInvestigationIds.push(investigationId);
      const merged = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation merged ${Date.now()}` });
      const target = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation merge target ${Date.now()}` });
      dedicatedIntrusionSetIds.push(target.id);
      const [work]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, merged.id, [INV_CONNECTOR_A], { investigationId });
      workIds.push(work.id);
      // The merge keeps the standard id of the merged entity in the stix ids of the target
      await mergeEntities(testContext, ADMIN_USER, target.id, [merged.id]);
      expect((await eventSourcesByWorkId(investigationId))[work.id]).toEqual({ id: target.id, name: target.name });
    });

    it('should tag the work with the internal id when the investigation is given by its standard id', async () => {
      const investigationId = await createWorkspace('investigation', 'Enrichment investigation (standard id)', 'edit');
      dedicatedInvestigationIds.push(investigationId);
      await addToInvestigation(investigationId, [enriched.id]);
      const loaded = await queryAsAdminWithSuccess({ query: gql`query W($id: String!) { workspace(id: $id) { standard_id } }`, variables: { id: investigationId } });
      const standardId = loaded.data?.workspace.standard_id;
      expect(standardId).not.toEqual(investigationId);
      const works: any[] = await askElementEnrichmentForConnectors(testContext, analyst, enriched.id, [INV_CONNECTOR_A], { investigationId: standardId });
      workIds.push(works[0].id);
      expect(((await loadWorkById(testContext, ADMIN_USER, works[0].id)) as any).investigation_id).toEqual(investigationId);
      expect(await listEnrichmentWorkIds(investigationId)).toEqual([works[0].id]);
    });

    it('should hide the works of an enriched entity the reader cannot load', async () => {
      // The analyst only has the TLP:GREEN marking
      expect(analyst.allowed_marking.some((m: any) => m.standard_id === TLP_RED)).toBe(false);
      const investigationId = await createWorkspace('investigation', 'Enrichment investigation (hidden entity)', 'view');
      dedicatedInvestigationIds.push(investigationId);
      const hidden = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation hidden ${Date.now()}`, objectMarking: [TLP_RED] });
      dedicatedIntrusionSetIds.push(hidden.id);
      await addToInvestigation(investigationId, [enriched.id, hidden.id]);
      const [visibleWork]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, enriched.id, [INV_CONNECTOR_A], { investigationId });
      const [hiddenWork]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, hidden.id, [INV_CONNECTOR_A], { investigationId });
      workIds.push(visibleWork.id, hiddenWork.id);
      expect(await listEnrichmentWorkIds(investigationId)).toEqual([visibleWork.id, hiddenWork.id].sort());
      expect(await listEnrichmentWorkIds(investigationId, USER_DISINFORMATION_ANALYST)).toEqual([visibleWork.id]);
      // The hidden work is not counted either
      const query = { query: ENRICHMENT_WORKS, variables: { id: investigationId, first: 50 } };
      const asAdmin = await queryAsAdminWithSuccess(query);
      expect(asAdmin.data?.workspace.enrichmentWorks.pageInfo.globalCount).toBe(2);
      const asAnalyst = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, query);
      expect(asAnalyst.data?.workspace.enrichmentWorks.pageInfo.globalCount).toBe(1);
    });
  });

  describe('investigation status', () => {
    const EDIT_STATUS = gql`
      mutation WorkInvestigationStatusEdit($id: ID!, $status: WorkInvestigationStatus!) {
        workInvestigationStatusEdit(workId: $id, status: $status) { id investigation_status }
      }
    `;
    const statusIntrusionSetIds: string[] = [];
    const statusOrganizationIds: string[] = [];
    const statusMalwareIds: string[] = [];

    afterAll(async () => {
      for (const id of statusIntrusionSetIds) {
        await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_INTRUSION_SET);
      }
      for (const id of statusMalwareIds) {
        await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_MALWARE);
      }
      for (const id of statusOrganizationIds) {
        await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
      }
    });

    /**
     * Start an enrichment of the given entity (the shared enriched entity by default), as admin, optionally linked to an investigation.
     */
    const startEnrichment = async (investigationId?: string, entityId?: string) => {
      const [work]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, entityId ?? enriched.id, [INV_CONNECTOR_A], { investigationId });
      workIds.push(work.id);
      return work.id as string;
    };

    // One intrusion set per test, so that its changes leave the shared enriched entity as it is
    const createStatusTarget = async () => {
      const target = await addIntrusionSet(testContext, ADMIN_USER, { name: `Investigation status target ${Date.now()}` });
      statusIntrusionSetIds.push(target.id);
      return target;
    };

    /**
     * Create an element while processing the work, so that the work touches it.
     */
    const touchUnderWork = async (workId: string) => {
      const created = await addIntrusionSet(await buildWorkerContext(workId), ADMIN_USER, { name: `Investigation status touched ${Date.now()}` });
      statusIntrusionSetIds.push(created.id);
    };

    /**
     * Declare and report the single expectation of the work, which completes it.
     */
    const completeWork = async (workId: string) => {
      await updateExpectationsNumber(testContext, ADMIN_USER, workId, 1);
      await reportExpectation(testContext, ADMIN_USER, workId);
    };

    /**
     * Read the investigation status stored on the work.
     */
    const statusOf = async (workId: string) => ((await loadWorkById(testContext, ADMIN_USER, workId)) as any).investigation_status;

    /**
     * Change the investigation status of the work as the analyst, through the GraphQL mutation.
     */
    const editAsAnalyst = (workId: string, status: string) => queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST, {
      query: EDIT_STATUS,
      variables: { id: workId, status },
    });

    it('should put a work to review when it created an entity that is not on the graph, even unlinked', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      expect(await statusOf(workId)).toBeUndefined();
      await touchUnderWork(workId);
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
    });

    it('should put a work straight to done when the enrichment touched nothing', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should put a work straight to done when the enrichment only updated the enriched entity', async () => {
      const target = await createStatusTarget();
      const workId = await startEnrichment(editableInvestigationId, target.id);
      await patchAttribute(await buildWorkerContext(workId), ADMIN_USER, target.id, ENTITY_TYPE_INTRUSION_SET, { description: 'enriched' });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should put a work to review when the enrichment added a marking to the enriched entity', async () => {
      const target = await createStatusTarget();
      const workId = await startEnrichment(editableInvestigationId, target.id);
      await patchAttribute(await buildWorkerContext(workId), ADMIN_USER, target.id, ENTITY_TYPE_INTRUSION_SET, { objectMarking: [TLP_RED] });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
      // The entity and its new marking ref were both touched: the ref is what put the work to review
      expect(((await loadWorkById(testContext, ADMIN_USER, workId)) as any).touched_ids).toHaveLength(2);
    });

    it('should put a work straight to done when what it created is already on the graph', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      const workerContext = await buildWorkerContext(workId);
      const onGraph = await addIntrusionSet(workerContext, ADMIN_USER, { name: `Investigation status on graph ${Date.now()}` });
      statusIntrusionSetIds.push(onGraph.id);
      await addToInvestigation(editableInvestigationId, [onGraph.id]);
      await patchAttribute(workerContext, ADMIN_USER, onGraph.id, ENTITY_TYPE_INTRUSION_SET, { description: 'already on the graph' });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should put a work to review when the enrichment set an existing author that is not on the graph', async () => {
      const author = await addOrganization(testContext, ADMIN_USER, { name: `Investigation status author ${Date.now()}` });
      statusOrganizationIds.push(author.id);
      const target = await createStatusTarget();
      const workId = await startEnrichment(editableInvestigationId, target.id);
      await patchAttribute(await buildWorkerContext(workId), ADMIN_USER, target.id, ENTITY_TYPE_INTRUSION_SET, { createdBy: author.id });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
    });

    it('should put a work to review when the enrichment linked an existing entity that is not on the graph', async () => {
      const existing = await addMalware(testContext, ADMIN_USER, { name: `Investigation status existing malware ${Date.now()}` });
      statusMalwareIds.push(existing.id);
      const target = await createStatusTarget();
      const workId = await startEnrichment(editableInvestigationId, target.id);
      await addStixCoreRelationship(await buildWorkerContext(workId), ADMIN_USER, { fromId: target.id, toId: existing.id, relationship_type: 'uses' });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
      // Only the new relationship was touched: the malware, created before the run, is what the review adds with it
      expect(((await loadWorkById(testContext, ADMIN_USER, workId)) as any).touched_ids).toHaveLength(1);
    });

    it('should put a work straight to done when the enrichment only updated the author the entity already had', async () => {
      const author = await addOrganization(testContext, ADMIN_USER, { name: `Investigation status existing author ${Date.now()}` });
      statusOrganizationIds.push(author.id);
      const target = await createStatusTarget();
      await patchAttribute(testContext, ADMIN_USER, target.id, ENTITY_TYPE_INTRUSION_SET, { createdBy: author.id });
      const workId = await startEnrichment(editableInvestigationId, target.id);
      await patchAttribute(await buildWorkerContext(workId), ADMIN_USER, author.id, ENTITY_TYPE_IDENTITY_ORGANIZATION, { description: 'updated by the enrichment' });
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should put a failed run that touched nothing straight to done, keeping its error', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await updateProcessedTime(testContext, ADMIN_USER, workId, 'domain not found', true);
      const work: any = await loadWorkById(testContext, ADMIN_USER, workId);
      expect(work.status).toEqual('complete');
      expect(work.investigation_status).toEqual('DONE');
      expect(work.errors.map((e: any) => e.message)).toEqual(['domain not found']);
    });

    it('should put a failed run to review when it brought something new before failing', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await touchUnderWork(workId);
      await updateExpectationsNumber(testContext, ADMIN_USER, workId, 1);
      await reportExpectation(testContext, ADMIN_USER, workId, { error: 'partial failure', source: 'bundle' });
      const work: any = await loadWorkById(testContext, ADMIN_USER, workId);
      expect(work.status).toEqual('complete');
      expect(work.investigation_status).toEqual('TO_REVIEW');
      expect(work.errors.map((e: any) => e.message)).toEqual(['partial failure']);
    });

    it('should not let a concurrent completion that found nothing new overwrite the review status or the touched ids', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      // A completion that loaded the work and read the touched ids before the other one wrote
      const staleWork: any = await loadWorkById(testContext, ADMIN_USER, workId);
      const nothingNew = await buildEnrichmentCompletion(testContext, staleWork);
      expect(nothingNew.params).toMatchObject({ investigation_status: 'DONE' });
      await touchUnderWork(workId);
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
      await elUpdate(testContext, staleWork._index, workId, { script: { source: nothingNew.source, lang: 'painless', params: nothingNew.params } });
      const work: any = await loadWorkById(testContext, ADMIN_USER, workId);
      expect(work.investigation_status).toEqual('TO_REVIEW');
      expect(work.touched_ids).toHaveLength(1);
    });

    it('should leave a work outside any investigation without status', async () => {
      const workId = await startEnrichment();
      await touchUnderWork(workId);
      await completeWork(workId);
      expect(await statusOf(workId)).toBeUndefined();
    });

    it('should let an editor of the investigation change the status both ways', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await touchUnderWork(workId);
      await completeWork(workId);
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
      const done = await editAsAnalyst(workId, 'DONE');
      expect(done.data?.workInvestigationStatusEdit).toEqual({ id: workId, investigation_status: 'DONE' });
      await editAsAnalyst(workId, 'TO_REVIEW');
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
    });

    it('should keep a reviewed work done when a later completion brings nothing new', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await touchUnderWork(workId);
      await completeWork(workId);
      await editAsAnalyst(workId, 'DONE');
      await updateProcessedTime(testContext, ADMIN_USER, workId, 'late connector message');
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should put a reviewed work back to review when a later completion brings new elements', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await touchUnderWork(workId);
      await completeWork(workId);
      await editAsAnalyst(workId, 'DONE');
      await touchUnderWork(workId);
      await updateProcessedTime(testContext, ADMIN_USER, workId, 'new bundle processed');
      expect(await statusOf(workId)).toEqual('TO_REVIEW');
    });

    it('should refuse a view-only member of the investigation', async () => {
      const workId = await startEnrichment(viewOnlyInvestigationId);
      await completeWork(workId);
      await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST, { query: EDIT_STATUS, variables: { id: workId, status: 'TO_REVIEW' } });
      expect(await statusOf(workId)).toEqual('DONE');
    });

    it('should refuse a work outside any investigation', async () => {
      const workId = await startEnrichment();
      await completeWork(workId);
      await expect(editWorkInvestigationStatus(testContext, analyst, workId, 'DONE' as any)).rejects.toThrow('Work not found');
    });

    it('should refuse a work that is not completed yet', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await expect(editWorkInvestigationStatus(testContext, analyst, workId, 'DONE' as any)).rejects.toThrow('Work is not completed yet');
      expect(await statusOf(workId)).toBeUndefined();
    });
  });

  describe('deletion', () => {
    const DELETE_WORK = gql`mutation WorkDelete($id: ID!) { workEdit(id: $id) { delete } }`;

    const startEnrichment = async (investigationId?: string) => {
      const [work]: any[] = await askElementEnrichmentForConnectors(testContext, ADMIN_USER, enriched.id, [INV_CONNECTOR_A], { investigationId });
      workIds.push(work.id);
      return work.id as string;
    };

    const exists = async (workId: string) => !!(await loadWorkById(testContext, ADMIN_USER, workId));

    it('should let an editor of the investigation delete its work', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await deleteWork(testContext, analyst, workId);
      expect(await exists(workId)).toBe(false);
    });

    it('should refuse a view-only member of the investigation', async () => {
      const workId = await startEnrichment(viewOnlyInvestigationId);
      await expect(deleteWork(testContext, analyst, workId)).rejects.toThrow('You are not allowed to do this.');
      expect(await exists(workId)).toBe(true);
    });

    it('should refuse an editor without the enrichment capability', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      const withoutEnrichment = { ...analyst, capabilities: analyst.capabilities.filter((c: any) => c.name !== 'KNOWLEDGE_KNENRICHMENT') };
      await expect(deleteWork(testContext, withoutEnrichment, workId)).rejects.toThrow('You are not allowed to do this.');
      expect(await exists(workId)).toBe(true);
    });

    it('should refuse a connector manager who cannot update investigations, through GraphQL', async () => {
      const workId = await startEnrichment(editableInvestigationId);
      await queryAsUserIsExpectedForbidden(USER_CONNECTOR, { query: DELETE_WORK, variables: { id: workId } });
      expect(await exists(workId)).toBe(true);
    });

    it('should refuse a user with both capabilities who is not a member, as for an unknown investigation', async () => {
      const notSharedId = await createWorkspace('investigation', 'Enrichment investigation (not shared)');
      try {
        const workId = await startEnrichment(notSharedId);
        expect(analyst.capabilities.map((c: any) => c.name)).toEqual(expect.arrayContaining(['INVESTIGATION_INUPDATE', 'KNOWLEDGE_KNENRICHMENT']));
        await expect(deleteWork(testContext, analyst, workId)).rejects.toThrow('Investigation not found');
        expect(await exists(workId)).toBe(true);
      } finally {
        await queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id: notSharedId } });
      }
    });

    it('should let a connector manager delete a work outside any investigation, through GraphQL', async () => {
      const workId = await startEnrichment();
      await queryAsUserWithSuccess(USER_CONNECTOR, { query: DELETE_WORK, variables: { id: workId } });
      expect(await exists(workId)).toBe(false);
    });

    it('should let anyone allowed to delete works delete the work of a deleted investigation', async () => {
      const deletedId = await createWorkspace('investigation', 'Enrichment investigation (deleted before its work)', 'view');
      const workId = await startEnrichment(deletedId);
      await queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id: deletedId } });
      await deleteWork(testContext, analyst, workId);
      expect(await exists(workId)).toBe(false);
    });
  });
});
