import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import gql from 'graphql-tag';
import { Readable } from 'stream';
import { ADMIN_USER, TEST_ORGANIZATION, testContext } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { utcDate } from '../../../src/utils/format';
import { deleteElement, executeProcessing, getElementsToDelete } from '../../../src/manager/retentionManager';
import { allFilesForPaths } from '../../../src/modules/internal/document/document-domain';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { uploadToStorage } from '../../../src/database/file-storage';
import { elIndex, elLoadById, elRawCount, elRawUpdateByQuery, elRefreshIndices } from '../../../src/database/engine';
import { INDEX_HISTORY, READ_INDEX_HISTORY, READ_INDEX_INTERNAL_OBJECTS, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import { DatabaseError } from '../../../src/config/errors';
import { deleteFile, loadFile } from '../../../src/database/file-storage';
import { deleteElementById, patchAttribute } from '../../../src/database/middleware';
import { RETENTION_MANAGER_USER } from '../../../src/utils/access';
import { ENTITY_TYPE_RETENTION_RULE } from '../../../src/modules/retentionRules/retentionRules-types';
import { checkRetentionRule, retentionRuleEditField } from '../../../src/modules/retentionRules/retentionRules-domain';
import type { RetentionRuleAddInput } from '../../../src/generated/graphql';
import { createStatusTemplate } from '../../../src/domain/status';
import { canDeleteElement } from '../../../src/database/data-consistency';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_IDENTITY_INDIVIDUAL } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntityRetentionRule } from '../../../src/modules/retentionRules/retentionRules-types';
import { ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY } from '../../../src/schema/internalObject';
import { BASE_TYPE_ENTITY } from '../../../src/schema/general';
import { generateInternalId } from '../../../src/schema/identifier';
import { emptyFilterGroup } from '../../../src/utils/filtering/filtering-utils';

describe('Retention Manager tests ', () => {
  const context = testContext;
  const lastModified = '2023-01-01T00:00:00.000Z';

  const globalPath = 'import/global';
  const fileName = 'fileToTestRetentionRule';
  const fileId = `${globalPath}/${fileName.toLowerCase()}`;
  const progressFileName = 'progressFile';
  const progressFileId = `${globalPath}/${progressFileName.toLowerCase()}`;

  const pendingPath = 'import/pending';
  const workbench1Name = 'workbench1';
  const workbench1Id = `${pendingPath}/${workbench1Name}`;
  const workbench2Name = 'workbench2';
  const workbench2Id = `${pendingPath}/${workbench2Name}`;
  let report1Id = '';
  let report2Id = '';

  let filesToDelete;
  let workbenchesToDelete;
  let initialFileCount: number;

  const CREATE_RETENTION_QUERY = gql`
      mutation RetentionRuleAdd($input: RetentionRuleAddInput!) {
          retentionRuleAdd(input: $input) {
              id
              name
              scope
              filters
              max_retention
          }
      }
  `;
  const DELETE_RETENTION_QUERY = gql`
      mutation RetentionRuleDelete($id: ID!) {
          retentionRuleEdit(id: $id) {
              delete
          }
      }
  `;

  const CREATE_REPORT_QUERY = gql`
    mutation ReportAdd($input: ReportAddInput!) {
      reportAdd(input: $input) {
        id
        standard_id
        name
        description
        published
      }
    }
  `;

  const CREATE_DRAFT_WORKSPACE_QUERY = gql`
      mutation DraftWorkspaceAdd($input: DraftWorkspaceAddInput!) {
          draftWorkspaceAdd(input: $input) {
              id
              standard_id
              entity_id
              name
              draft_status
              created_at
              validationWork {
                  id
              }
          }
      }
  `;

  const WORKFLOW_DEFINITION_SET_MUTATION = gql`
    mutation WorkflowDefinitionSet($entityType: String!, $definition: String!) {
      workflowDefinitionSet(entityType: $entityType, definition: $definition) {
        id
      }
    }
  `;

  const WORKFLOW_DEFINITION_PUBLISH_MUTATION = gql`
    mutation WorkflowDefinitionPublish($entityType: String!) {
      workflowDefinitionPublish(entityType: $entityType) {
        id
      }
    }
  `;

  const WORKFLOW_DEFINITION_DELETE_MUTATION = gql`
    mutation WorkflowDefinitionDelete($entityType: String!) {
      workflowDefinitionDelete(entityType: $entityType) {
        id
      }
    }
  `;

  const emptyStringFilters = JSON.stringify(emptyFilterGroup);
  beforeAll(async () => {
    // create a file not modified since '2023-01-01T00:00:00.000Z'
    const fileToUpload = {
      createReadStream: () => Readable.from('This is a file content.'),
      filename: fileName,
    };
    await uploadToStorage(context, ADMIN_USER, globalPath, fileToUpload, {});
    const fileUpdateQuery = {
      script: {
        params: { lastModified },
        source: 'ctx._source.lastModified = params.lastModified;',
      },
      query: {
        bool: {
          must: [
            { term: { 'internal_id.keyword': { value: fileId } } },
          ],
        },
      },
    };
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      wait_for_completion: true,
      body: fileUpdateQuery,
    }).catch((err: Error) => {
      throw DatabaseError('Error updating elastic', { cause: err });
    });
    const file = await loadFile(context, ADMIN_USER, fileId);
    expect(file?.lastModified).toEqual(lastModified);
    expect(file?.uploadStatus).toEqual('complete');
    expect(file?.id).toEqual(fileId);
    // create a file not modified since '2023-01-01T00:00:00.000Z' and with uploadStatus = 'progress'
    const progressFileToUpload = {
      createReadStream: () => Readable.from('This is a file content.'),
      filename: progressFileName,
    };
    await uploadToStorage(context, ADMIN_USER, globalPath, progressFileToUpload, {});
    const progressFileUpdateQuery = {
      script: {
        params: { lastModified, progress: 'progress' },
        source: 'ctx._source.lastModified = params.lastModified; ctx._source.uploadStatus = params.progress;',
      },
      query: {
        bool: {
          must: [
            { term: { 'internal_id.keyword': { value: progressFileId } } },
          ],
        },
      },
    };
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      wait_for_completion: true,
      body: progressFileUpdateQuery,
    }).catch((err: Error) => {
      throw DatabaseError('Error updating elastic', { cause: err });
    });
    // create a workbench not modified since '2023-01-01T00:00:00.000Z'
    const workbench1ToUpload = {
      createReadStream: () => Readable.from('This is a file content.'),
      filename: workbench1Name,
    };
    await uploadToStorage(context, ADMIN_USER, pendingPath, workbench1ToUpload, {});
    const workbench1UpdateQuery = {
      script: {
        params: { lastModified },
        source: 'ctx._source.lastModified = params.lastModified;',
      },
      query: {
        bool: {
          must: [
            { term: { 'internal_id.keyword': { value: workbench1Id } } },
          ],
        },
      },
    };
    await elRawUpdateByQuery({
      index: [READ_INDEX_INTERNAL_OBJECTS],
      refresh: true,
      wait_for_completion: true,
      body: workbench1UpdateQuery,
    }).catch((err: Error) => {
      throw DatabaseError('Error updating elastic', { cause: err });
    });
    const workbench1 = await loadFile(context, ADMIN_USER, workbench1Id);
    expect(workbench1?.lastModified).toEqual(lastModified);
    // create a workbench (not modified since now)
    const workbench2ToUpload = {
      createReadStream: () => Readable.from('This is a file content.'),
      filename: workbench2Name,
    };
    await uploadToStorage(context, ADMIN_USER, pendingPath, workbench2ToUpload, {});
    // create a report not modified since '2023-01-01T00:00:00.000Z'
    const REPORT1_TO_CREATE = {
      input: {
        name: 'report1',
        description: 'Report description',
        published: '2020-02-26T00:51:35.000Z',
        objects: [
          'campaign--92d46985-17a6-4610-8be8-cc70c82ed214',
          'relationship--e35b3fc1-47f3-4ccb-a8fe-65a0864edd02',
        ],
      },
    };
    const report1 = await queryAsAdmin({
      query: CREATE_REPORT_QUERY,
      variables: REPORT1_TO_CREATE,
    });
    report1Id = <string>report1?.data?.reportAdd?.id || '';
    const report1UpdateQuery = {
      script: {
        params: { lastModified },
        source: 'ctx._source.updated_at = params.lastModified;',
      },
      query: {
        bool: {
          must: [
            { term: { 'internal_id.keyword': { value: report1Id } } },
          ],
        },
      },
    };
    await elRawUpdateByQuery({
      index: [READ_INDEX_STIX_DOMAIN_OBJECTS],
      refresh: true,
      wait_for_completion: true,
      body: report1UpdateQuery,
    }).catch((err: Error) => {
      throw DatabaseError('Error updating elastic', { cause: err });
    });
    // create a report (not modified since now)
    const REPORT2_TO_CREATE = {
      input: {
        name: 'report2',
        description: 'Report description',
        published: '2020-02-26T00:51:35.000Z',
        objects: [
          'campaign--92d46985-17a6-4610-8be8-cc70c82ed214',
          'relationship--e35b3fc1-47f3-4ccb-a8fe-65a0864edd02',
        ],
      },
    };
    const report2 = await queryAsAdmin({
      query: CREATE_REPORT_QUERY,
      variables: REPORT2_TO_CREATE,
    });
    report2Id = <string>report2?.data?.reportAdd?.id || '';
  });
  afterAll(async () => {
    // delete the remaining file
    const progressDeleted = await deleteFile(context, ADMIN_USER, progressFileId);
    expect(progressDeleted?.id).toEqual(progressFileId);
    // delete the remaining workbench
    const workbench2Deleted = await deleteFile(context, ADMIN_USER, workbench2Id);
    expect(workbench2Deleted?.id).toEqual(workbench2Id);
    // delete the remaining report
    const report2Deleted = await deleteElementById(context, ADMIN_USER, report2Id, ENTITY_TYPE_CONTAINER_REPORT);
    expect(report2Deleted?.id).toEqual(report2Id);
  });
  it('should create and delete retention rules', async () => {
    // create retention rules
    const knowledgeRule_toCreate = {
      input: {
        name: 'Knowledge rule',
        max_retention: 2,
        retention_unit: 'days',
        scope: 'knowledge',
        filters: emptyStringFilters,
        // Inactive so the background retention manager skips it: an active rule lets it delete
        // report1 while a later test deletes it too, which times out on the entity lock.
        active: false,
      },
    };
    const fileRule_toCreate = {
      input: {
        name: 'File rule',
        max_retention: 2,
        retention_unit: 'days',
        scope: 'file',
        filters: emptyStringFilters,
        active: false, // same reason: the manager would delete the test's file while a later test does
      },
    };
    const draftRule_toCreate = {
      input: {
        name: 'Draft rule',
        max_retention: 2,
        retention_unit: 'days',
        scope: 'draft',
        filters: emptyStringFilters,
        active: false, // same reason: the manager would delete draft workspaces other tests still use
      },
    };
    const knowledgeRuleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: knowledgeRule_toCreate,
    });
    const knowledgeRule = knowledgeRuleQuery.data?.retentionRuleAdd;
    expect(knowledgeRule.name).toEqual('Knowledge rule');
    expect(knowledgeRule.scope).toEqual('knowledge');
    expect(knowledgeRule.max_retention).toEqual(2);
    expect(knowledgeRule.id).not.toBeNull();
    const fileRuleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: fileRule_toCreate,
    });
    const fileRule = fileRuleQuery.data?.retentionRuleAdd;
    expect(fileRule.name).toEqual('File rule');
    expect(fileRule.scope).toEqual('file');
    expect(fileRule.max_retention).toEqual(2);
    expect(fileRule.id).not.toBeNull();
    const draftRuleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: draftRule_toCreate,
    });
    const draftRule = draftRuleQuery.data?.retentionRuleAdd;
    expect(draftRule.name).toEqual('Draft rule');
    expect(draftRule.scope).toEqual('draft');
    expect(draftRule.max_retention).toEqual(2);
    expect(draftRule.id).not.toBeNull();
    // delete retention rules
    const knowledgeRuleDeletion = await queryAsAdmin({
      query: DELETE_RETENTION_QUERY,
      variables: { id: knowledgeRule.id },
    });
    expect(knowledgeRuleDeletion.data?.retentionRuleEdit.delete).toEqual(knowledgeRule.id);
    const fileRuleDeletion = await queryAsAdmin({
      query: DELETE_RETENTION_QUERY,
      variables: { id: fileRule.id },
    });
    expect(fileRuleDeletion.data?.retentionRuleEdit.delete).toEqual(fileRule.id);
    const draftRuleDeletion = await queryAsAdmin({
      query: DELETE_RETENTION_QUERY,
      variables: { id: draftRule.id },
    });
    expect(draftRuleDeletion.data?.retentionRuleEdit.delete).toEqual(draftRule.id);
  });
  it('should fetch the correct files to be deleted by a retention rule on files', async () => {
    // check the number of files imported in Data/import
    const files = await allFilesForPaths(testContext, ADMIN_USER, [globalPath]);
    initialFileCount = files.length;
    expect(initialFileCount).toBeGreaterThanOrEqual(2); // at least the 2 files created in beforeAll
    // retention rule on files not modified since 2023-07-01
    const before = utcDate('2023-07-01T00:00:00.000Z');
    filesToDelete = await getElementsToDelete(context, 'file', before);
    expect(filesToDelete.edges.length).toEqual(1); // fileToTestRetentionRule is the only file that has not been modified since 'before' and with uploadStatus = complete
    expect(filesToDelete.edges[0].node.id).toEqual(fileId);
    // retention rule on all the files
    const filesToDelete2 = await getElementsToDelete(context, 'file', utcDate());
    expect(filesToDelete2.edges.length).toEqual(initialFileCount - 1); // all the complete-status files (progressFile excluded because uploadStatus = 'progress')
  });
  it('should fetch the correct files to be deleted by a retention rule on workbenches', async () => {
    // retention rule on workbenches not modified since 2023-07-01
    const before = utcDate('2023-07-01T00:00:00.000Z');
    workbenchesToDelete = await getElementsToDelete(context, 'workbench', before);
    expect(workbenchesToDelete.edges.length).toEqual(1); // workbench1 is the only workbench that has not been modified since 'before'
    expect(workbenchesToDelete.edges[0].node.id).toEqual(workbench1Id);
  });
  it('should fetch the correct report to be deleted by a retention rule on knowledge', async () => {
    // retention rule on knowledge not modified since 2023-07-01
    const before = utcDate('2023-07-01T00:00:00.000Z');
    const reportsToDelete = await getElementsToDelete(context, 'knowledge', before);
    expect(reportsToDelete.edges.length).toEqual(1);
    expect(reportsToDelete.edges[0].node.id).toEqual(report1Id);
    const canDeleteReport = await canDeleteElement(context, ADMIN_USER, reportsToDelete.edges[0].node);
    expect(canDeleteReport).toBeTruthy();
  });
  it('should fetch individuals to delete', async () => {
    // retention rule on workbenches not modified since 2023-07-01
    const before = utcDate();
    const filters = {
      mode: 'and',
      filters: [{
        key: ['entity_type'],
        values: [ENTITY_TYPE_IDENTITY_INDIVIDUAL],
        operator: 'eq',
        mode: 'or',
      }],
      filterGroups: [],
    };
    const elementsToDelete = await getElementsToDelete(context, 'knowledge', before, JSON.stringify(filters));
    expect(elementsToDelete.edges.length).toEqual(3);
    const adminIndividual = elementsToDelete.edges.find((e: any) => e.node.name === 'admin');
    expect(await canDeleteElement(context, ADMIN_USER, adminIndividual.node)).toBeFalsy();
    const otherIndividual = elementsToDelete.edges.find((e: any) => !e.node.contact_information);
    expect(await canDeleteElement(context, ADMIN_USER, otherIndividual.node)).toBeTruthy();
  });
  it('should delete the fetched files and workbenches', async () => {
    // delete file
    await deleteElement(context, 'file', fileId); // should delete fileToTestRetentionRule
    const files = await allFilesForPaths(testContext, ADMIN_USER, [globalPath]);
    expect(files.length).toEqual(initialFileCount - 1); // initialFileCount files - fileToTestRetentionRule that should have been deleted
    // delete workbench
    await deleteElement(context, 'workbench', workbench1Id); // should delete workbench1
    const workbenches = await allFilesForPaths(testContext, ADMIN_USER, [pendingPath]);
    expect(workbenches.length).toEqual(1); // the 2 created workbenches - workbench1 that should have been deleted
    // delete report
    await deleteElement(context, 'knowledge', report1Id, { knowledgeType: ENTITY_TYPE_CONTAINER_REPORT, forceRefresh: true }); // should delete report1
    const report1deleted = await elLoadById(testContext, ADMIN_USER, report1Id);
    expect(report1deleted).toBeUndefined();
  });
  it('should not delete organization with members', async () => {
    await expect(() => deleteElement(context, 'knowledge', TEST_ORGANIZATION.id, { knowledgeType: ENTITY_TYPE_IDENTITY_ORGANIZATION }))
      .rejects.toThrowError('Cannot delete an organization that has members.');
  });
  it('should not delete individual associated to user', async () => {
    const individualUserId = 'identity--cfb1de38-c40a-5f51-81f3-35036a4e3b91'; // admin individual
    await expect(() => deleteElement(context, 'knowledge', individualUserId, { knowledgeType: ENTITY_TYPE_IDENTITY_INDIVIDUAL }))
      .rejects.toThrowError('Cannot delete an individual corresponding to a user');
  });
  it('should fetch history entries to be deleted by a retention rule on history scope', async () => {
    // A very large retention window should include all history entries
    const before = utcDate();
    const historyElements = await getElementsToDelete(context, 'history', before);
    expect(historyElements.edges.length).toBeGreaterThan(0);
    // All returned elements must come from the history index (entity_type = 'History')
    historyElements.edges.forEach((edge: any) => {
      expect(edge.node.entity_type).toBe('History');
    });
  });
  it('should return 0 history entries when retention window excludes all entries', async () => {
    // A date far in the past → no entries should be older than that date
    const beforeThePlatformExisted = utcDate('2000-01-01T00:00:00.000Z');
    const historyElements = await getElementsToDelete(context, 'history', beforeThePlatformExisted);
    expect(historyElements.edges.length).toBe(0);
  });
  it('should delete a history entry using deleteElement with history scope', async () => {
    // Fetch one existing history entry
    const before = utcDate();
    const historyElements = await getElementsToDelete(context, 'history', before);
    expect(historyElements.edges.length).toBeGreaterThan(0);
    const historyEntryId = historyElements.edges[0].node.id;
    // Delete it via the retention manager
    await deleteElement(context, 'history', historyEntryId, { forceRefresh: true });
    // Verify it is no longer findable
    const deleted = await elLoadById(testContext, ADMIN_USER, historyEntryId, { indices: READ_INDEX_HISTORY });
    expect(deleted).toBeUndefined();
  });
  it('should execute processing for history scope: patch the rule and collect deleted entries', async () => {
    // Insert a synthetic History entry old enough to be caught by a 1-minute retention rule
    const historyId = generateInternalId();
    const historyDate = utcDate().subtract(5, 'minutes').toDate();
    const historyEntry = {
      internal_id: historyId,
      standard_id: `history--${historyId}`,
      base_type: BASE_TYPE_ENTITY,
      entity_type: ENTITY_TYPE_HISTORY,
      event_type: 'mutation',
      event_scope: 'create',
      event_status: 'success',
      created_at: historyDate,
      updated_at: historyDate,
      timestamp: historyDate.toISOString(),
      user_id: ADMIN_USER.id,
      group_ids: [],
      organization_ids: [],
      context_data: { message: 'test history entry for executeProcessing retention test' },
    };
    await elIndex(INDEX_HISTORY, historyEntry);

    // Create a history retention rule (inactive so the background daemon won't race with us)
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] History processing rule',
          max_retention: 1,
          retention_unit: 'minutes',
          scope: 'history',
          filters: emptyStringFilters,
          active: false,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    // Ensure there are history entries older than 1
    const before = utcDate().subtract(1, 'minutes');
    const historyElements = await getElementsToDelete(context, 'history', before);
    expect(historyElements.edges.length).toBeGreaterThan(0);
    // Run executeProcessing for this rule
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'history',
      max_retention: 1,
      retention_unit: 'minutes',
      filters: emptyStringFilters,
      active: true,
    } as any);
    // Wait for Elasticsearch automatic index refresh (1s default)
    await new Promise((resolve) => setTimeout(resolve, 1500));
    // The rule should have been patched with last_execution_date and last_deleted_count
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_execution_date).toBeDefined();
    expect(updatedRule?.last_deleted_count).toBeGreaterThan(0);
    expect(updatedRule?.remaining_count).toBeGreaterThanOrEqual(0);
    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });
  it('should execute processing for history scope with no elements: rule patched with 0 deleted, no publishUserAction', async () => {
    // Create a history retention rule with a window far in the past (no entries)
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] History rule no deletion',
          max_retention: 36500, // 100 years → nothing older than that
          retention_unit: 'days',
          scope: 'history',
          filters: emptyStringFilters,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    // Error left by a previous run
    await patchAttribute(context, RETENTION_MANAGER_USER, rule.id, ENTITY_TYPE_RETENTION_RULE, { last_error: 'some-id: previous failure' });
    const failedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(failedRule?.last_error).toBe('some-id: previous failure');
    // Only the retention manager writes it
    const clearByUser = retentionRuleEditField(context, ADMIN_USER, rule.id, [{ key: 'last_error', value: [null] }]);
    await expect(clearByUser).rejects.toThrowError('Cannot update a field managed by the retention manager');
    // Run executeProcessing — nothing should be deleted
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'history',
      max_retention: 36500,
      retention_unit: 'days',
      filters: emptyStringFilters,
      active: true,
    } as any);
    // Rule should be patched but with 0 deletions (publishUserAction NOT called since deletedCount = 0)
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_execution_date).toBeDefined();
    expect(updatedRule?.last_deleted_count).toBe(0);
    // A run without error clears the previous error
    expect(updatedRule?.last_error).toBeFalsy();
    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });
  it('should execute processing for history scope on an old-format history entry', async () => {
    // History entry as written before OpenCTI 5.3.0: lowercase entity type, no event_scope
    const historyId = generateInternalId();
    const historyDate = utcDate('2020-01-01T00:00:00.000Z').toDate();
    await elIndex(INDEX_HISTORY, {
      internal_id: historyId,
      standard_id: `history--${historyId}`,
      base_type: BASE_TYPE_ENTITY,
      entity_type: 'history',
      event_type: 'create',
      created_at: historyDate,
      updated_at: historyDate,
      timestamp: historyDate.toISOString(),
      user_id: ADMIN_USER.id,
      group_ids: [],
      organization_ids: [],
      context_data: { message: 'old-format history entry for retention test' },
    });
    const countLegacyEntry = () => elRawCount({ index: READ_INDEX_HISTORY, body: { query: { ids: { values: [historyId] } } } });
    expect(await countLegacyEntry()).toBe(1);
    // 5 years: only the old-format entry is older than that
    const maxRetention = 5 * 365;
    const before = utcDate().subtract(maxRetention, 'days');
    const historyElements = await getElementsToDelete(context, 'history', before);
    expect(historyElements.edges.map((edge: any) => edge.node.id)).toEqual([historyId]);
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] History rule old-format entry',
          max_retention: maxRetention,
          retention_unit: 'days',
          scope: 'history',
          filters: emptyStringFilters,
          active: false,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'history',
      max_retention: maxRetention,
      retention_unit: 'days',
      filters: emptyStringFilters,
      active: true,
    } as any);
    await elRefreshIndices([READ_INDEX_HISTORY]);
    expect(await countLegacyEntry()).toBe(0);
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_deleted_count).toBe(1);
    expect(updatedRule?.last_error).toBeFalsy();
    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });
  it('should fetch activity log entries to be deleted by a retention rule on activity scope', async () => {
    // A very large retention window should include all activity log entries
    const before = utcDate();
    const activityElements = await getElementsToDelete(context, 'activity', before);
    // All returned elements must be of entity_type 'Activity'
    activityElements.edges.forEach((edge: any) => {
      expect(edge.node.entity_type).toBe('Activity');
    });
  });
  it('should return 0 activity log entries when retention window excludes all entries', async () => {
    // A date far in the past → no entries should be older than that date
    const beforeThePlatformExisted = utcDate('2000-01-01T00:00:00.000Z');
    const activityElements = await getElementsToDelete(context, 'activity', beforeThePlatformExisted);
    expect(activityElements.edges.length).toBe(0);
  });
  it('should delete an activity log entry using deleteElement with activity scope', async () => {
    // Insert a synthetic Activity entry in the history index to be able to delete it
    const activityId = generateInternalId();
    const activityDate = utcDate().subtract(5, 'minutes').toDate();
    const activityEntry = {
      internal_id: activityId,
      standard_id: activityId,
      base_type: BASE_TYPE_ENTITY,
      entity_type: ENTITY_TYPE_ACTIVITY,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      event_status: 'success',
      created_at: activityDate,
      updated_at: activityDate,
      timestamp: activityDate.toISOString(),
      user_id: ADMIN_USER.id,
      group_ids: [],
      organization_ids: [],
      context_data: { message: 'test activity entry for retention test' },
    };
    await elIndex(INDEX_HISTORY, activityEntry);
    // Verify it was indexed
    const indexed = await elLoadById(testContext, ADMIN_USER, activityId, { indices: READ_INDEX_HISTORY });
    expect(indexed).toBeDefined();
    // Delete it via the retention manager
    await deleteElement(context, 'activity', activityId, { forceRefresh: true });
    // Verify it is no longer findable
    const deleted = await elLoadById(testContext, ADMIN_USER, activityId, { indices: READ_INDEX_HISTORY });
    expect(deleted).toBeUndefined();
  });
  it('should execute processing for activity scope: patch the rule and collect deleted entries', async () => {
    // Insert a synthetic Activity entry old enough to be caught by a 1-minute retention rule
    const activityId = generateInternalId();
    const activityDate = utcDate().subtract(5, 'minutes').toDate();
    const activityEntry = {
      internal_id: activityId,
      standard_id: activityId,
      base_type: BASE_TYPE_ENTITY,
      entity_type: ENTITY_TYPE_ACTIVITY,
      event_type: 'authentication',
      event_scope: 'login',
      event_access: 'administration',
      event_status: 'success',
      created_at: activityDate,
      updated_at: activityDate,
      timestamp: activityDate.toISOString(),
      user_id: ADMIN_USER.id,
      group_ids: [],
      organization_ids: [],
      context_data: { message: 'test activity entry for executeProcessing retention test' },
    };
    await elIndex(INDEX_HISTORY, activityEntry);
    // Create an activity retention rule with 1-minute window (inactive so the background daemon won't race with us)
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] Activity processing rule',
          max_retention: 1,
          retention_unit: 'minutes',
          scope: 'activity',
          filters: emptyStringFilters,
          active: false,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    // Ensure the synthetic entry is in the deletion window
    const before = utcDate().subtract(1, 'minutes');
    const activityElements = await getElementsToDelete(context, 'activity', before);
    expect(activityElements.edges.length).toBeGreaterThan(0);
    // Run executeProcessing
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'activity',
      max_retention: 1,
      retention_unit: 'minutes',
      filters: emptyStringFilters,
      active: true,
    } as any);
    // Wait for Elasticsearch automatic index refresh (1s default)
    await new Promise((resolve) => setTimeout(resolve, 1500));
    // The rule should be patched with last_execution_date and last_deleted_count > 0
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_execution_date).toBeDefined();
    expect(updatedRule?.last_deleted_count).toBeGreaterThan(0);
    expect(updatedRule?.remaining_count).toBeGreaterThanOrEqual(0);
    // The synthetic entry must no longer be findable
    const deletedEntry = await elLoadById(testContext, ADMIN_USER, activityId, { indices: READ_INDEX_HISTORY });
    expect(deletedEntry).toBeUndefined();
    // Cleanup rule
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });
  it('should skip processing and not patch the rule when active is false', async () => {
    // Create a rule then call executeProcessing with active: false
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] Inactive rule skip',
          max_retention: 1,
          retention_unit: 'minutes',
          scope: 'knowledge',
          filters: emptyStringFilters,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();

    // Execute with active: false – should return immediately without patching
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'knowledge',
      max_retention: 1,
      retention_unit: 'minutes',
      filters: emptyStringFilters,
      active: false,
    } as any);

    // Rule must NOT have been patched (last_execution_date stays null)
    const unchangedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(unchangedRule?.last_execution_date).toBeNull();

    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });

  it('should execute processing for activity scope with no elements: rule patched with 0 deleted', async () => {
    // Create an activity retention rule with a window far in the past (no entries)
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] Activity rule no deletion',
          max_retention: 36500, // 100 years → nothing older than that
          retention_unit: 'days',
          scope: 'activity',
          filters: emptyStringFilters,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    // Run executeProcessing — nothing should be deleted
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'activity',
      max_retention: 36500,
      retention_unit: 'days',
      filters: emptyStringFilters,
      active: true,
    } as any);
    // Rule should be patched but with 0 deletions
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_execution_date).toBeDefined();
    expect(updatedRule?.last_deleted_count).toBe(0);
    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });

  it('should execute processing for draft scope with no elements: rule patched with 0 deleted', async () => {
    // Create an draft retention rule with a window far in the past (no entries)
    const ruleQuery = await queryAsAdmin({
      query: CREATE_RETENTION_QUERY,
      variables: {
        input: {
          name: '[Test] Draft rule no deletion',
          max_retention: 36500, // 100 years → nothing older than that
          retention_unit: 'days',
          scope: 'draft',
          filters: emptyStringFilters,
        },
      },
    });
    const rule = ruleQuery.data?.retentionRuleAdd;
    expect(rule).toBeDefined();
    // Run executeProcessing — nothing should be deleted
    await executeProcessing(context, {
      id: rule.id,
      name: rule.name,
      scope: 'draft',
      max_retention: 36500,
      retention_unit: 'days',
      filters: emptyStringFilters,
      active: true,
    } as any);
    // Rule should be patched but with 0 deletions
    const updatedRule = await elLoadById(testContext, ADMIN_USER, rule.id) as unknown as BasicStoreEntityRetentionRule;
    expect(updatedRule?.last_execution_date).toBeDefined();
    expect(updatedRule?.last_deleted_count).toBe(0);
    // Cleanup
    await queryAsAdmin({ query: DELETE_RETENTION_QUERY, variables: { id: rule.id } });
  });
  it('should not delete recent draft and should delete old draft using deleteElement with draft scope', async () => {
    // Create a draft
    const draftName = 'testDraft';
    const draftEntityId = 'testId';
    const createdDraft = await queryAsAdmin({
      query: CREATE_DRAFT_WORKSPACE_QUERY,
      variables: { input: { name: draftName, entity_id: draftEntityId } },
    });
    expect(createdDraft.data?.draftWorkspaceAdd).toBeDefined();
    const draftId = createdDraft.data?.draftWorkspaceAdd.id;
    // A date far in the past → draft should be too recent for deletion
    const beforeThePlatformExisted = utcDate('2000-01-01T00:00:00.000Z');
    const draftElementRecent = await getElementsToDelete(context, 'draft', beforeThePlatformExisted);
    expect(draftElementRecent.edges.length).toBe(0);
    // A date that results in making the draft old enough to require deletion
    const before = utcDate();
    const draftElementOld = await getElementsToDelete(context, 'draft', before);
    expect(draftElementOld.edges.length).toBeGreaterThan(0);
    // Delete it via the retention manager
    await deleteElement(context, 'draft', draftId, { forceRefresh: true });
    // Verify it is no longer findable
    const deleted = await elLoadById(testContext, ADMIN_USER, draftId, { indices: READ_INDEX_INTERNAL_OBJECTS });
    expect(deleted).toBeUndefined();
  });
  it('should only fetch drafts matching the filters of a filtered draft retention rule', async () => {
    // Create two drafts with different names
    const matchingDraft = await queryAsAdmin({
      query: CREATE_DRAFT_WORKSPACE_QUERY,
      variables: { input: { name: 'retentionMatchingDraft', entity_id: 'retentionMatchingId' } },
    });
    const otherDraft = await queryAsAdmin({
      query: CREATE_DRAFT_WORKSPACE_QUERY,
      variables: { input: { name: 'retentionOtherDraft', entity_id: 'retentionOtherId' } },
    });
    const matchingDraftId = matchingDraft.data?.draftWorkspaceAdd.id;
    const otherDraftId = otherDraft.data?.draftWorkspaceAdd.id;
    expect(matchingDraftId).toBeDefined();
    expect(otherDraftId).toBeDefined();
    // Filtered rule on the draft name
    const filters = {
      mode: 'and',
      filters: [{ key: ['name'], values: ['retentionMatchingDraft'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    };
    const before = utcDate();
    const elementsToDelete = await getElementsToDelete(context, 'draft', before, JSON.stringify(filters));
    const idsToDelete = elementsToDelete.edges.map((e: any) => e.node.id);
    expect(idsToDelete).toContain(matchingDraftId);
    expect(idsToDelete).not.toContain(otherDraftId);
    // Delete only the matching draft, the other one must still exist
    await deleteElement(context, 'draft', matchingDraftId, { forceRefresh: true });
    const deleted = await elLoadById(testContext, ADMIN_USER, matchingDraftId, { indices: READ_INDEX_INTERNAL_OBJECTS });
    expect(deleted).toBeUndefined();
    const kept = await elLoadById(testContext, ADMIN_USER, otherDraftId, { indices: READ_INDEX_INTERNAL_OBJECTS });
    expect(kept).toBeDefined();
    // Cleanup
    await deleteElement(context, 'draft', otherDraftId, { forceRefresh: true });
  });
  it('should match drafts on their workflow status, with workflow_id or its deprecated alias', async () => {
    const initialTemplate = await createStatusTemplate(testContext, ADMIN_USER, { name: `Retention draft initial ${Date.now()}`, color: '#000000' });
    const otherTemplate = await createStatusTemplate(testContext, ADMIN_USER, { name: `Retention draft other ${Date.now()}`, color: '#ffffff' });
    const finalTemplate = await createStatusTemplate(testContext, ADMIN_USER, { name: `Retention draft final ${Date.now()}`, color: '#ff0000' });
    // A DraftWorkspace workflow can only be published with a validateDraft action
    const definition = JSON.stringify({
      id: 'retention-draft-status-workflow',
      name: 'Retention draft status workflow',
      initialState: initialTemplate.id,
      states: [{ statusId: initialTemplate.id }, { statusId: otherTemplate.id }, { statusId: finalTemplate.id }],
      transitions: [
        { from: initialTemplate.id, to: otherTemplate.id, event: 'other_event' },
        { from: otherTemplate.id, to: finalTemplate.id, event: 'validate_event', syncActions: [{ type: 'validateDraft' }] },
      ],
    });
    const draft = await queryAsAdmin({
      query: CREATE_DRAFT_WORKSPACE_QUERY,
      variables: { input: { name: 'retentionWorkflowStatusDraft', entity_id: 'retentionWorkflowStatusId' } },
    });
    const draftId = draft.data?.draftWorkspaceAdd.id;
    expect(draftId).toBeDefined();
    try {
      const setResult = await queryAsAdmin({ query: WORKFLOW_DEFINITION_SET_MUTATION, variables: { entityType: 'DraftWorkspace', definition } });
      expect(setResult.errors).toBeUndefined();
      // Publishing projects the initial status onto the existing draft
      const publishResult = await queryAsAdmin({ query: WORKFLOW_DEFINITION_PUBLISH_MUTATION, variables: { entityType: 'DraftWorkspace' } });
      expect(publishResult.errors).toBeUndefined();

      const statusFilters = (key: string, templateId: string) => JSON.stringify({
        mode: 'and',
        filters: [{ key: [key], values: [templateId], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      });
      const checkInput = (filters: string) => ({ name: 'check draft status', filters, max_retention: 0, retention_unit: 'days', scope: 'draft' }) as RetentionRuleAddInput;
      const before = utcDate();
      for (const key of ['workflow_id', 'workflowInstanceCurrentState']) {
        // Deletion path: the draft in the initial status is selected, not with another status
        const matching = await getElementsToDelete(context, 'draft', before, statusFilters(key, initialTemplate.id));
        expect(matching.edges.map((e: any) => e.node.id)).toContain(draftId);
        const other = await getElementsToDelete(context, 'draft', before, statusFilters(key, otherTemplate.id));
        expect(other.edges.map((e: any) => e.node.id)).not.toContain(draftId);
        // Rule check path (retentionRuleCheck)
        expect(await checkRetentionRule(context, ADMIN_USER, checkInput(statusFilters(key, initialTemplate.id)))).toBeGreaterThanOrEqual(1);
        expect(await checkRetentionRule(context, ADMIN_USER, checkInput(statusFilters(key, otherTemplate.id)))).toBe(0);
      }
    } finally {
      await queryAsAdmin({ query: WORKFLOW_DEFINITION_DELETE_MUTATION, variables: { entityType: 'DraftWorkspace' } });
      await deleteElement(context, 'draft', draftId, { forceRefresh: true });
    }
  });
});
