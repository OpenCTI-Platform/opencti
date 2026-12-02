import { expect, it, describe, beforeAll, afterAll } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, testContext, USER_SECURITY } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { elLoadById } from '../../../src/database/engine';
import { taskQuery } from '../../../src/manager/taskManager';
import { pushAll } from '../../../src/utils/arrayUtil';
import { BASE_TYPE_ENTITY } from '../../../src/schema/general';
import { queryAsUser } from '../../utils/testQueryHelper';
import { executionContext } from '../../../src/utils/access';
import { deleteElementById } from '../../../src/database/middleware';
import { addExternalReference, externalReferenceAddRelation, externalReferenceDelete } from '../../../src/domain/externalReference';
import { addCampaign } from '../../../src/domain/campaign';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { createQueryTask, deleteTask } from '../../../src/domain/backgroundTask';

const LIST_QUERY = gql`
  query externalReferences(
    $first: Int
    $after: ID
    $orderBy: ExternalReferencesOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
    externalReferences(
      first: $first
      after: $after
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          source_name
          description
          url
          hash
          external_id
        }
      }
    }
  }
`;

const READ_QUERY = gql`
  query externalReference($id: String!) {
    externalReference(id: $id) {
      id
      source_name
      description
      url
      hash
      external_id
      editContext {
        focusOn
        name
      }
    }
  }
`;

describe('ExternalReference resolver standard behavior', () => {
  let externalReferenceInternalId;
  let campaignId;
  const externalReferenceStixId = 'external-reference--e8ff325d-d51b-4e0e-aa1f-9e19ae6c6a65';
  it('should externalReference created', async () => {
    const CREATE_QUERY = gql`
      mutation ExternalReferenceAdd($input: ExternalReferenceAddInput!) {
        externalReferenceAdd(input: $input) {
          id
          source_name
          description
          url
          hash
          external_id
        }
      }
    `;
    // Create the external reference
    const EXTERNAL_REFERENCE_TO_CREATE = {
      input: {
        stix_id: externalReferenceStixId,
        source_name: 'ExternalReferenceForTest',
        description: 'ExternalReference description',
        url: 'https://www.google.com',
      },
    };
    const externalReference = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: EXTERNAL_REFERENCE_TO_CREATE,
    });
    expect(externalReference).not.toBeNull();
    expect(externalReference.data.externalReferenceAdd).not.toBeNull();
    expect(externalReference.data.externalReferenceAdd.source_name).toEqual('ExternalReferenceForTest');
    externalReferenceInternalId = externalReference.data.externalReferenceAdd.id;
  });
  it('should externalReference loaded by internal id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: externalReferenceInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.externalReference).not.toBeNull();
    expect(queryResult.data.externalReference.id).toEqual(externalReferenceInternalId);
  });
  it('should list externalReferences', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10 } });
    expect(queryResult.data.externalReferences.edges.length).toEqual(10);
  });
  it('should list externalReferences with filter', async () => {
    // See https://github.com/OpenCTI-Platform/opencti/issues/7210
    const myFilter = {
      mode: 'and',
      filters: [{ key: ['entity_type'], values: ['External-Reference'], operator: 'eq', mode: 'or' }],
      filterGroups: [{
        mode: 'and',
        filters: [{ key: ['source_name'], values: ['ExternalReferenceForTest'], operator: 'starts_with', mode: 'or' }],
        filterGroups: [],
      }],
    };
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10, filters: myFilter } });
    expect(queryResult.data.externalReferences.edges.length).toEqual(1);

    // Verify that the same filter works in background tasks too
    const task = {
      task_filters: JSON.stringify(myFilter),
      type: 'QUERY',
      scope: 'KNOWLEDGE',
      task_expected_number: 1,
    };

    const elements = [];
    await taskQuery(testContext, ADMIN_USER, task, (results) => {
      pushAll(elements, results);
    });

    expect(elements.length).toBe(1);
  });
  it('should update externalReference', async () => {
    const UPDATE_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!, $input: [EditInput]!) {
        externalReferenceEdit(id: $id) {
          fieldPatch(input: $input) {
            id
            description
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: {
        id: externalReferenceInternalId,
        input: { key: 'description', value: ['ExternalReference - test'] },
      },
    });
    expect(queryResult.data.externalReferenceEdit.fieldPatch.description).toEqual('ExternalReference - test');
  });
  it('should context patch externalReference', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!, $input: EditContext) {
        externalReferenceEdit(id: $id) {
          contextPatch(input: $input) {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: externalReferenceInternalId, input: { focusOn: 'description' } },
    });
    expect(queryResult.data.externalReferenceEdit.contextPatch.id).toEqual(externalReferenceInternalId);
  });
  it('should externalReference editContext to be accurate', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: externalReferenceInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.externalReference).not.toBeNull();
    expect(queryResult.data.externalReference.id).toEqual(externalReferenceInternalId);
    expect(queryResult.data.externalReference.editContext[0].focusOn).toEqual('description');
  });
  it('should context clean externalReference', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!) {
        externalReferenceEdit(id: $id) {
          contextClean {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: externalReferenceInternalId },
    });
    expect(queryResult.data.externalReferenceEdit.contextClean.id).toEqual(externalReferenceInternalId);
  });
  it('should add relation in externalReference', async () => {
    const campaign = await elLoadById(testContext, ADMIN_USER, 'campaign--92d46985-17a6-4610-8be8-cc70c82ed214');
    campaignId = campaign.internal_id;
    const RELATION_ADD_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!, $input: StixRefRelationshipAddInput!) {
        externalReferenceEdit(id: $id) {
          relationAdd(input: $input) {
            id
            from {
              ... on StixDomainObject {
                externalReferences {
                  edges {
                    node {
                      id
                      standard_id
                    }
                  }
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_ADD_QUERY,
      variables: {
        id: externalReferenceInternalId,
        input: {
          fromId: campaignId,
          relationship_type: 'external-reference',
        },
      },
    });
    expect(queryResult.data.externalReferenceEdit.relationAdd.from.externalReferences.edges.length).toEqual(1);
  });
  it('should add relation in externalReference even with low confidence', async () => {
    const campaign = await elLoadById(testContext, ADMIN_USER, 'campaign--92d46985-17a6-4610-8be8-cc70c82ed214');
    campaignId = campaign.internal_id;
    const RELATION_ADD_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!, $input: StixRefRelationshipAddInput!) {
        externalReferenceEdit(id: $id) {
          relationAdd(input: $input) {
            id
            from {
              ... on StixDomainObject {
                externalReferences {
                  edges {
                    node {
                      id
                      standard_id
                    }
                  }
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsUser(USER_SECURITY, {
      query: RELATION_ADD_QUERY,
      variables: {
        id: externalReferenceInternalId,
        input: {
          fromId: campaignId,
          relationship_type: 'external-reference',
        },
      },
    });
    expect(queryResult.data.externalReferenceEdit.relationAdd.from.externalReferences.edges.length).toEqual(1);
  });
  it('should delete relation in externalReference', async () => {
    const RELATION_DELETE_QUERY = gql`
      mutation ExternalReferenceEdit($id: ID!, $fromId: StixRef!, $relationship_type: String!) {
        externalReferenceEdit(id: $id) {
          relationDelete(fromId: $fromId, relationship_type: $relationship_type) {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_DELETE_QUERY,
      variables: {
        id: externalReferenceInternalId,
        fromId: campaignId,
        relationship_type: 'external-reference',
      },
    });
    expect(queryResult.data.externalReferenceEdit.relationDelete.id).toEqual(externalReferenceInternalId);
  });
  it('should externalReference deleted', async () => {
    const DELETE_QUERY = gql`
      mutation externalReferenceDelete($id: ID!) {
        externalReferenceEdit(id: $id) {
          delete
        }
      }
    `;
    // Delete the externalReference
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: externalReferenceInternalId },
    });
    // Verify is no longer found
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: externalReferenceStixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.externalReference).toBeNull();
  });
});

// See https://github.com/OpenCTI-Platform/opencti/issues/12400
// The 'external-reference' relationship type only differs from the 'External-Reference' entity type by its case,
// and elastic normalizes types in lowercase: a task on external references must not target the relationships.
describe('ExternalReference background tasks', () => {
  const typeFilters = JSON.stringify({
    mode: 'and',
    filters: [{ key: ['entity_type'], values: ['External-Reference'], operator: 'eq', mode: 'or' }],
    filterGroups: [],
  });
  const taskActions = [{ type: 'ADD', context: { field: 'objectLabel', type: 'RELATIONSHIP', values: [] } }];
  let draftId;
  let draftContext;
  let liveReference;
  let draftReference;
  const campaignIds = [];

  // Creates an external reference linked to a campaign in the given context, so the 'external-reference' relationship exists
  const createReferenceWithRelation = async (context, name) => {
    const reference = await addExternalReference(context, ADMIN_USER, { source_name: name, url: `https://example.com/${name}` });
    const campaign = await addCampaign(context, ADMIN_USER, { name: `Campaign ${name}` });
    campaignIds.push(campaign.internal_id);
    await externalReferenceAddRelation(context, ADMIN_USER, reference.internal_id, { fromId: campaign.internal_id, relationship_type: 'external-reference' });
    return reference;
  };
  const listTaskElements = async (context) => {
    const elements = [];
    const task = { task_filters: typeFilters, type: 'QUERY', scope: 'KNOWLEDGE' };
    await taskQuery(context, ADMIN_USER, task, (results) => {
      pushAll(elements, results);
    });
    return elements;
  };
  const expectTaskOnEntitiesOnly = async (context, reference) => {
    const elements = await listTaskElements(context);
    expect(elements.map((e) => e.internal_id)).toContain(reference.internal_id);
    expect(elements.filter((e) => e.base_type !== BASE_TYPE_ENTITY).map((e) => e.entity_type)).toEqual([]);
    // The expected number of the task matches the elements the task processes
    const queryTask = await createQueryTask(context, ADMIN_USER, { filters: typeFilters, actions: taskActions, scope: 'KNOWLEDGE' });
    try {
      expect(queryTask.task_expected_number).toEqual(elements.length);
    } finally {
      await deleteTask(testContext, ADMIN_USER, queryTask.id);
    }
  };

  beforeAll(async () => {
    liveReference = await createReferenceWithRelation(testContext, 'ExternalReferenceTaskLive');
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: 'External reference background task draft' });
    draftId = draft.id;
    draftContext = { ...executionContext('testing', ADMIN_USER), draft_context: draftId };
    draftReference = await createReferenceWithRelation(draftContext, 'ExternalReferenceTaskDraft');
  });
  afterAll(async () => {
    if (draftId) {
      // Deleting the draft deletes everything created inside
      await deleteElementById(testContext, ADMIN_USER, draftId, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
    await externalReferenceDelete(testContext, ADMIN_USER, liveReference.internal_id);
    await Promise.all(campaignIds.map((id) => deleteElementById(testContext, ADMIN_USER, id, 'Campaign').catch(() => undefined)));
  });

  it('should only target external references in a background task', async () => {
    await expectTaskOnEntitiesOnly(testContext, liveReference);
  });
  it('should only target external references in a background task in a draft', async () => {
    await expectTaskOnEntitiesOnly(draftContext, draftReference);
  });
});
