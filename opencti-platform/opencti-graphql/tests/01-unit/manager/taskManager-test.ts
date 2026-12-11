import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  baseOperationBuilder,
  buildContainersElementsBundle,
  sendResultToQueue,
  taskHandlerGenerator,
  taskList,
  workflowBypassOperationCallback,
  workflowTransitionOperationCallback,
} from '../../../src/manager/taskManager';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { pushBundleToWorker } from '../../../src/database/rabbitmq';
import { reportExpectation, updateExpectationsNumber } from '../../../src/domain/work';
import { updateTask } from '../../../src/domain/backgroundTask';
import { setWorkflowStatus, triggerWorkflowEvent } from '../../../src/modules/workflow/domain/workflow-domain';
import { internalFindByIds } from '../../../src/database/middleware-loader';
import { resolveUserByIdFromCache } from '../../../src/modules/user/user-domain';
import {
  ACTION_TYPE_ADD_GROUPS,
  ACTION_TYPE_ADD_ORGANIZATIONS,
  ACTION_TYPE_ENRICHMENT,
  ACTION_TYPE_ENROLL_PLAYBOOK,
  ACTION_TYPE_MERGE,
  ACTION_TYPE_REMOVE_AUTH_MEMBERS,
  ACTION_TYPE_REMOVE_FROM_DRAFT,
  ACTION_TYPE_REMOVE_GROUPS,
  ACTION_TYPE_REMOVE_ORGANIZATIONS,
  ACTION_TYPE_RESTORE,
  ACTION_TYPE_RULE_APPLY,
  ACTION_TYPE_RULE_CLEAR,
  ACTION_TYPE_RULE_ELEMENT_RESCAN,
  ACTION_TYPE_SEND_EMAIL,
} from '../../../src/domain/backgroundTask-common';

vi.mock('../../../src/database/rabbitmq', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    pushBundleToWorker: vi.fn(),
  };
});

vi.mock('../../../src/domain/work', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    updateExpectationsNumber: vi.fn(),
    reportExpectation: vi.fn(),
  };
});

vi.mock('../../../src/modules/user/user-domain', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    resolveUserByIdFromCache: vi.fn(),
  };
});

vi.mock('../../../src/database/cache', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    getEntityFromCache: vi.fn().mockResolvedValue({}),
  };
});

vi.mock('../../../src/domain/backgroundTask', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    updateTask: vi.fn(),
  };
});

vi.mock('../../../src/modules/workflow/domain/workflow-domain', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    setWorkflowStatus: vi.fn(),
    triggerWorkflowEvent: vi.fn(),
  };
});

const containers = [{
  _id: '3b753144-0565-448b-b65a-abb333a01979',
  _index: 'opencti_stix_domain_objects-000001',
  base_type: 'ENTITY',
  entity_type: 'Grouping',
  id: '3b753144-0565-448b-b65a-abb333a01979',
  internal_id:
    '3b753144-0565-448b-b65a-abb333a01979',
  standard_id: 'grouping--33a015b6-acb1-563b-8fb7-426bfd9e9a15',
}];
const element = {
  _id: '41107f85-f2dc-4422-b615-c12e8ea67aec',
  _index: 'opencti_stix_domain_objects-000001',
  base_type: 'ENTITY',
  entity_type: 'Threat-Actor-Individual',
  first_seen: '1970-01-01T00:00:00.000Z',
  id: '41107f85-f2dc-4422-b615-c12e8ea67aec',
  internal_id: '41107f85-f2dc-4422-b615-c12e8ea67aec',
  last_seen: '5138-11-16T09:46:40.000Z',
  sort: [1749547966450],
  standard_id: 'threat-actor--b84197db-ff53-5167-a6c7-c7cd0fff0277',
};
const expectedIncludedWithNeighborsFieldPatch = [{
  key: 'objects',
  operation: 'add',
  value: [element.id, `${element.id}toId`, `${element.id}rel`],
}];
const expectedWithoutNeighborsFieldPatch = [{
  key: 'objects',
  operation: 'add',
  value: [element.id],
}];
const relationshipElement = {
  ...element,
  entity_type: 'stix-core-relationship',
  fromId: 'malware-id',
  toId: 'location-id',
};

vi.mock('../../../src/database/middleware-loader', () => {
  return {
    internalFindByIds: vi.fn(),
    fullRelationsList: vi.fn().mockImplementation((_c, _u, _t, args) => {
      const { callback, fromOrToId } = args;
      const mockRelations = fromOrToId ? fromOrToId.map((id: string) => {
        return { fromId: id, toId: `${id}toId`, id: `${id}rel` };
      }) : [];
      if (callback) {
        callback(mockRelations);
      }
      return mockRelations;
    }),
  };
});

describe('TaskMananger objectsFromElements tests', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('buildContainersElementsBundle should return object', async () => {
    const objects = await buildContainersElementsBundle(testContext, ADMIN_USER, containers, [element], true, 'ADD');
    expect(objects[0].extensions[STIX_EXT_OCTI].opencti_operation).toEqual('patch');
    expect(objects[0].extensions[STIX_EXT_OCTI].opencti_field_patch).toEqual(expectedIncludedWithNeighborsFieldPatch);

    const objectsWithout = await buildContainersElementsBundle(testContext, ADMIN_USER, containers, [element], false, 'ADD');
    expect(objectsWithout[0].extensions[STIX_EXT_OCTI].opencti_operation).toEqual('patch');
    expect(objectsWithout[0].extensions[STIX_EXT_OCTI].opencti_field_patch).toEqual(expectedWithoutNeighborsFieldPatch);
  });

  it('does not include relationship endpoints when removing a relationship from a container', async () => {
    const objects = await buildContainersElementsBundle(testContext, ADMIN_USER, containers, [relationshipElement], false, 'REMOVE');

    expect(objects[0].extensions[STIX_EXT_OCTI].opencti_field_patch).toEqual([{
      key: 'objects',
      operation: 'remove',
      value: [relationshipElement.id],
    }]);
  });
});

describe('TaskManager sendResultToQueue tests', () => {
  const context = testContext;
  const user = ADMIN_USER;
  const task = {
    work_id: 'work-123',
    connector_id: 'connector-456',
    draft_context: null,
  };

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('should send each object individually when forceNoSplit is not set', async () => {
    const objects = [
      { id: 'object-1', type: 'indicator' },
      { id: 'object-2', type: 'malware' },
      { id: 'object-3', type: 'report' },
    ];

    await sendResultToQueue(context, user, task, objects);

    // Each object should be sent in its own bundle call
    expect(pushBundleToWorker).toHaveBeenCalledTimes(3);

    // Each call should have exactly 1 object in the bundle
    for (let i = 0; i < 3; i += 1) {
      const call = vi.mocked(pushBundleToWorker).mock.calls[i];
      expect(call[0]).toBe(context);
      expect(call[1]).toBe(user);
      expect(call[2]).toBe('connector-456');
      const message = call[3] as { type: string; content: string; work_id: string; no_split: boolean };
      expect(message.type).toBe('bundle');
      expect(message.work_id).toBe('work-123');
      expect(message.no_split).toBe(false);
      const bundle = JSON.parse(Buffer.from(message.content, 'base64').toString('utf-8'));
      expect(bundle.type).toBe('bundle');
      expect(bundle.objects).toHaveLength(1);
      expect(bundle.objects[0].id).toBe(objects[i].id);
    }

    // Expectations are now tracked inside pushBundleToWorker itself (mocked here),
    // so taskManager no longer calls updateExpectationsNumber directly.
    expect(updateExpectationsNumber).not.toHaveBeenCalled();
  });

  it('should send all objects in a single bundle when forceNoSplit is true', async () => {
    const objects = [
      { id: 'object-1', type: 'indicator' },
      { id: 'object-2', type: 'malware' },
      { id: 'object-3', type: 'report' },
    ];

    await sendResultToQueue(context, user, task, objects, { forceNoSplit: true });

    // Only one call to pushBundleToWorker
    expect(pushBundleToWorker).toHaveBeenCalledTimes(1);

    const call = vi.mocked(pushBundleToWorker).mock.calls[0];
    expect(call[0]).toBe(context);
    expect(call[1]).toBe(user);
    expect(call[2]).toBe('connector-456');
    const message = call[3] as { type: string; content: string; work_id: string; no_split: boolean };
    expect(message.type).toBe('bundle');
    expect(message.work_id).toBe('work-123');
    expect(message.no_split).toBe(true);

    // All objects should be in the single bundle
    const bundle = JSON.parse(Buffer.from(message.content, 'base64').toString('utf-8'));
    expect(bundle.type).toBe('bundle');
    expect(bundle.objects).toHaveLength(3);
    expect(bundle.objects.map((o: { id: string }) => o.id)).toEqual(['object-1', 'object-2', 'object-3']);

    // Expectations are tracked inside pushBundleToWorker itself (mocked here).
    expect(updateExpectationsNumber).not.toHaveBeenCalled();
  });

  it('should not call pushBundleToWorker when objects array is empty', async () => {
    await sendResultToQueue(context, user, task, []);

    expect(pushBundleToWorker).not.toHaveBeenCalled();
    expect(updateExpectationsNumber).not.toHaveBeenCalled();
  });

  it('should set draft_id from task.draft_context', async () => {
    const taskWithDraft = { ...task, draft_context: 'draft-789' };
    const objects = [{ id: 'object-1', type: 'indicator' }];

    await sendResultToQueue(context, user, taskWithDraft, objects);

    const message = vi.mocked(pushBundleToWorker).mock.calls[0][3] as { draft_id: string };
    expect(message.draft_id).toBe('draft-789');
  });

  it('should set draft_id to null when task has no draft_context', async () => {
    const objects = [{ id: 'object-1', type: 'indicator' }];

    await sendResultToQueue(context, user, task, objects);

    const message = vi.mocked(pushBundleToWorker).mock.calls[0][3] as { draft_id: string | null };
    expect(message.draft_id).toBeNull();
  });

  it('should set applicant_id to user id', async () => {
    const objects = [{ id: 'object-1', type: 'indicator' }];

    await sendResultToQueue(context, user, task, objects);

    const message = vi.mocked(pushBundleToWorker).mock.calls[0][3] as { applicant_id: string };
    expect(message.applicant_id).toBe(user.id);
  });
});

describe('baseOperationBuilder', () => {
  const baseElement = { id: 'element-id', entity_type: 'Malware' };

  // -- KNOWLEDGE_CHANGE on custom fields --

  const customFieldDefinitions = [
    { id: 'cf-score', name: 'x_opencti_cf_score', field_type: 'integer', entity_types: ['Malware'] },
    { id: 'cf-note', name: 'x_opencti_cf_note', field_type: 'string', entity_types: ['stix-core-relationship'] },
  ];

  it('should build custom field values inputs for KNOWLEDGE_CHANGE on a custom field', () => {
    const operations = [
      { type: 'REPLACE', context: { field: 'x_opencti_cf_score', type: 'ATTRIBUTE', values: ['42'] } },
      { type: 'ADD', context: { field: 'description', type: 'ATTRIBUTE', values: ['new description'] } },
    ];

    const result = baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement, customFieldDefinitions);

    expect(result.opencti_field_patch).toEqual([
      { key: 'custom_field_values', value: [{ field_name: 'x_opencti_cf_score', int_value: 42 }], operation: 'add' },
      { key: 'description', value: ['new description'], operation: 'add' },
    ]);
  });

  // The server clears a single-value field on remove only if it holds the given value: the value must reach it
  it('should keep the value of a REMOVE on a single-value field', () => {
    const operations = [
      { type: 'REMOVE', context: { field: 'severity', type: 'ATTRIBUTE', values: ['low'] } },
      { type: 'REMOVE', context: { field: 'x_opencti_cf_score', type: 'ATTRIBUTE', values: ['42'] } },
    ];

    expect(baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement, customFieldDefinitions).opencti_field_patch).toEqual([
      { key: 'severity', value: ['low'], operation: 'remove' },
      { key: 'custom_field_values', value: [{ field_name: 'x_opencti_cf_score', int_value: 42 }], operation: 'remove' },
    ]);
  });

  it('should skip a custom field not carried by the element type', () => {
    const operations = [{ type: 'REMOVE', context: { field: 'x_opencti_cf_note', type: 'ATTRIBUTE', values: [] } }];

    expect(baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement, customFieldDefinitions).opencti_field_patch).toEqual([]);
    expect(baseOperationBuilder('KNOWLEDGE_CHANGE', operations, { id: 'rel-id', entity_type: 'targets' }, customFieldDefinitions).opencti_field_patch)
      .toEqual([{ key: 'custom_field_values', value: [{ field_name: 'x_opencti_cf_note' }], operation: 'remove' }]);
  });

  // -- KNOWLEDGE_CHANGE --

  it('should build patch operation for KNOWLEDGE_CHANGE with regular field', () => {
    const operations = [{
      type: 'ADD',
      context: { field: 'description', type: 'ATTRIBUTE', values: ['new description'] },
    }];

    const result = baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement);

    expect(result.opencti_operation).toBe('patch');
    expect(result.opencti_field_patch).toEqual([{
      key: 'description',
      value: ['new description'],
      operation: 'add',
    }]);
  });

  it('should build patch operation for KNOWLEDGE_CHANGE with RELATION type and convert field name', () => {
    const operations = [{
      type: 'ADD',
      context: { field: 'object-marking', type: 'RELATION', values: ['marking-id'] },
    }];

    const result = baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement);

    expect(result.opencti_operation).toBe('patch');
    // The key should be converted via schemaRelationsRefDefinition.convertDatabaseNameToInputName
    expect(result.opencti_field_patch[0].value).toEqual(['marking-id']);
    expect(result.opencti_field_patch[0].operation).toBe('add');
  });

  it('should remap description to x_opencti_description for StixCyberObservable', () => {
    const observableElement = { id: 'obs-id', entity_type: 'Domain-Name' };
    const operations = [{
      type: 'ADD',
      context: { field: 'description', type: 'ATTRIBUTE', values: ['some description'] },
    }];

    const result = baseOperationBuilder('KNOWLEDGE_CHANGE', operations, observableElement);

    expect(result.opencti_field_patch[0].key).toBe('x_opencti_description');
  });

  it('should NOT remap description for non-observable entity types', () => {
    const operations = [{
      type: 'ADD',
      context: { field: 'description', type: 'ATTRIBUTE', values: ['some description'] },
    }];

    const result = baseOperationBuilder('KNOWLEDGE_CHANGE', operations, baseElement);

    expect(result.opencti_field_patch[0].key).toBe('description');
  });

  // -- KNOWLEDGE_TRASH --

  it('should build delete operation for KNOWLEDGE_TRASH', () => {
    const result = baseOperationBuilder('KNOWLEDGE_TRASH', [], baseElement);

    expect(result.opencti_operation).toBe('delete');
  });

  // -- ACTION_TYPE_RESTORE --

  it('should build restore operation for ACTION_TYPE_RESTORE', () => {
    const result = baseOperationBuilder(ACTION_TYPE_RESTORE, [], baseElement);

    expect(result.opencti_operation).toBe('restore');
  });

  // -- KNOWLEDGE_REMOVE --

  it('should build delete_force operation for KNOWLEDGE_REMOVE', () => {
    const result = baseOperationBuilder('KNOWLEDGE_REMOVE', [], baseElement);

    expect(result.opencti_operation).toBe('delete_force');
  });

  // -- ACTION_TYPE_ENRICHMENT --

  it('should build enrichment operation with connector_ids', () => {
    const operations = [{ context: { values: ['connector-1', 'connector-2'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_ENRICHMENT, operations, baseElement);

    expect(result.opencti_operation).toBe('enrichment');
    expect(result.connector_ids).toEqual(['connector-1', 'connector-2']);
  });

  it('should pass the investigation id of an enrichment operation', () => {
    const operations = [{ context: { values: ['connector-1'], options: { investigationId: 'investigation-1' } } }];

    const result = baseOperationBuilder(ACTION_TYPE_ENRICHMENT, operations, baseElement);

    expect(result.investigation_id).toBe('investigation-1');
  });

  it('should not add an investigation id when none is given', () => {
    const operations = [{ context: { values: ['connector-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_ENRICHMENT, operations, baseElement);

    expect(result).not.toHaveProperty('investigation_id');
  });

  // -- ACTION_TYPE_MERGE --

  it('should build merge operation with target and source ids', () => {
    const operations = [{ context: { values: ['source-1', 'source-2'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_MERGE, operations, baseElement);

    expect(result.opencti_operation).toBe('merge');
    expect(result.merge_target_id).toBe('element-id');
    expect(result.merge_source_ids).toEqual(['source-1', 'source-2']);
  });

  // -- ACTION_TYPE_REMOVE_FROM_DRAFT --

  it('should build revert_draft operation for ACTION_TYPE_REMOVE_FROM_DRAFT', () => {
    const result = baseOperationBuilder(ACTION_TYPE_REMOVE_FROM_DRAFT, [], baseElement);

    expect(result.opencti_operation).toBe('revert_draft');
  });

  // -- ACTION_TYPE_RULE_APPLY --

  it('should build rule_apply operation with rule id', () => {
    const operations = [{ context: { rule_id: 'rule-123' } }];

    const result = baseOperationBuilder(ACTION_TYPE_RULE_APPLY, operations, baseElement);

    expect(result.opencti_operation).toBe(ACTION_TYPE_RULE_APPLY.toLowerCase());
    expect(result.opencti_rule).toBe('rule-123');
  });

  // -- ACTION_TYPE_RULE_CLEAR --

  it('should build rule_clear operation with rule id', () => {
    const operations = [{ context: { rule_id: 'rule-123' } }];

    const result = baseOperationBuilder(ACTION_TYPE_RULE_CLEAR, operations, baseElement);

    expect(result.opencti_operation).toBe(ACTION_TYPE_RULE_CLEAR.toLowerCase());
    expect(result.opencti_rule).toBe('rule-123');
  });

  // -- ACTION_TYPE_RULE_ELEMENT_RESCAN --

  it('should build rules_rescan operation for ACTION_TYPE_RULE_ELEMENT_RESCAN', () => {
    const result = baseOperationBuilder(ACTION_TYPE_RULE_ELEMENT_RESCAN, [], baseElement);

    expect(result.opencti_operation).toBe('rules_rescan');
  });

  // -- Share / Unshare --

  it('should build share operation with organization ids', () => {
    const operations = [{ context: { values: ['org-1', 'org-2'] } }];
    // Use a share action type — adapt to the actual constant used by isShareAction()
    const result = baseOperationBuilder('SHARE_MULTIPLE', operations, baseElement);

    expect(result.opencti_operation).toBe('share');
    expect(result.sharing_organization_ids).toEqual(['org-1', 'org-2']);
    expect(result.sharing_direct_container).toBe(false);
  });

  it('should build unshare operation with organization ids', () => {
    const operations = [{ context: { values: ['org-1'] } }];
    const result = baseOperationBuilder('UNSHARE_MULTIPLE', operations, baseElement);

    expect(result.opencti_operation).toBe('unshare');
    expect(result.sharing_organization_ids).toEqual(['org-1']);
    expect(result.sharing_direct_container).toBe(false);
  });

  // -- ACTION_TYPE_REMOVE_AUTH_MEMBERS --

  it('should build clear_access_restriction operation', () => {
    const result = baseOperationBuilder(ACTION_TYPE_REMOVE_AUTH_MEMBERS, [], baseElement);

    expect(result.opencti_operation).toBe('clear_access_restriction');
  });

  // -- Organizations --

  it('should build add_organizations operation with org ids', () => {
    const operations = [{ context: { values: ['org-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_ADD_ORGANIZATIONS, operations, baseElement);

    expect(result.opencti_operation).toBe('add_organizations');
    expect(result.organization_ids).toEqual(['org-1']);
  });

  it('should build remove_organizations operation with org ids', () => {
    const operations = [{ context: { values: ['org-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_REMOVE_ORGANIZATIONS, operations, baseElement);

    expect(result.opencti_operation).toBe('remove_organizations');
    expect(result.organization_ids).toEqual(['org-1']);
  });

  // -- Groups --

  it('should build add_groups operation with group ids', () => {
    const operations = [{ context: { values: ['group-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_ADD_GROUPS, operations, baseElement);

    expect(result.opencti_operation).toBe('add_groups');
    expect(result.group_ids).toEqual(['group-1']);
  });

  it('should build remove_groups operation with group ids', () => {
    const operations = [{ context: { values: ['group-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_REMOVE_GROUPS, operations, baseElement);

    expect(result.opencti_operation).toBe('remove_groups');
    expect(result.group_ids).toEqual(['group-1']);
  });

  // -- ACTION_TYPE_SEND_EMAIL --

  it('should build send_email operation with template id', () => {
    const operations = [{ context: { values: 'template-abc' } }];

    const result = baseOperationBuilder(ACTION_TYPE_SEND_EMAIL, operations, baseElement);

    expect(result.opencti_operation).toBe('send_email');
    expect(result.template_id).toBe('template-abc');
  });

  // -- ACTION_TYPE_ENROLL_PLAYBOOK --

  it('should build enroll_playbook operation', () => {
    const operations = [{ context: { values: ['playbook-id-1'] } }];

    const result = baseOperationBuilder(ACTION_TYPE_ENROLL_PLAYBOOK, operations, baseElement);

    expect(result.opencti_operation).toBe('enroll_playbook');
    expect(result.playbook_id).toBe('playbook-id-1');
  });

  // -- Unknown action type --

  it('should return empty object for unknown action type', () => {
    const result = baseOperationBuilder('UNKNOWN_ACTION', [], baseElement);

    expect(result).toEqual({});
  });
});

describe('workflowBypassOperationCallback', () => {
  const task = { id: 'task-id', work_id: 'work-id', task_processed_number: 0 };
  const buildOperations = (applyTransitionActions: boolean) => [{
    type: 'REPLACE',
    context: { field: 'x_opencti_workflow_id', type: 'ATTRIBUTE', values: ['status-id'], options: { applyTransitionActions } },
  }];

  afterEach(() => {
    vi.clearAllMocks();
  });

  it.each([true, false])('should force the status of each element with applyTransitionActions %s', async (applyTransitionActions) => {
    vi.mocked(setWorkflowStatus).mockResolvedValue({ success: true });
    const callback = workflowBypassOperationCallback(testContext, ADMIN_USER, task, buildOperations(applyTransitionActions));

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);
    await callback.reportOnWork();

    expect(setWorkflowStatus).toHaveBeenCalledTimes(2);
    expect(setWorkflowStatus).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'entity-1', 'status-id', applyTransitionActions);
    expect(setWorkflowStatus).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'entity-2', 'status-id', applyTransitionActions);
    expect(updateExpectationsNumber).toHaveBeenCalledWith(testContext, ADMIN_USER, 'work-id', 2);
    expect(reportExpectation).toHaveBeenCalledTimes(2);
    expect(reportExpectation).toHaveBeenCalledWith(testContext, ADMIN_USER, 'work-id', undefined);
    expect(updateTask).toHaveBeenCalledWith(testContext, 'task-id', { task_processed_number: 2 });
  });

  it('should continue with the next elements when one element fails or is rejected', async () => {
    vi.mocked(setWorkflowStatus)
      .mockRejectedValueOnce(new Error('boom'))
      .mockResolvedValueOnce({ success: false, reason: 'not mapped' })
      .mockResolvedValueOnce({ success: true });
    const callback = workflowBypassOperationCallback(testContext, ADMIN_USER, task, buildOperations(true));

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }, { internal_id: 'entity-3' }]);
    await callback.reportOnWork();

    expect(setWorkflowStatus).toHaveBeenCalledTimes(3);
    expect(reportExpectation).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'work-id', { error: 'boom', source: 'entity-1' });
    expect(reportExpectation).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'work-id', { error: 'not mapped', source: 'entity-2' });
    expect(reportExpectation).toHaveBeenNthCalledWith(3, testContext, ADMIN_USER, 'work-id', undefined);
    expect(updateTask).toHaveBeenCalledWith(testContext, 'task-id', { task_processed_number: 3 });
  });

  it('should count the processed elements across pages from the current progress', async () => {
    vi.mocked(setWorkflowStatus).mockResolvedValue({ success: true });
    const callback = workflowBypassOperationCallback(testContext, ADMIN_USER, { ...task, task_processed_number: 5 }, buildOperations(true));

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);
    await callback([{ internal_id: 'entity-3' }, { internal_id: 'entity-4' }]);

    expect(updateTask).toHaveBeenNthCalledWith(1, testContext, 'task-id', { task_processed_number: 7 });
    expect(updateTask).toHaveBeenNthCalledWith(2, testContext, 'task-id', { task_processed_number: 9 });
  });

  it('should report on the work only once every page is applied', async () => {
    vi.mocked(setWorkflowStatus).mockResolvedValue({ success: true });
    const callback = workflowBypassOperationCallback(testContext, ADMIN_USER, task, buildOperations(true));

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);
    await callback([{ internal_id: 'entity-3' }]);

    expect(updateExpectationsNumber).not.toHaveBeenCalled();
    expect(reportExpectation).not.toHaveBeenCalled();

    await callback.reportOnWork();

    expect(updateExpectationsNumber).toHaveBeenCalledTimes(1);
    expect(updateExpectationsNumber).toHaveBeenCalledWith(testContext, ADMIN_USER, 'work-id', 3);
    expect(reportExpectation).toHaveBeenCalledTimes(3);
  });
});

describe('workflowTransitionOperationCallback', () => {
  const task = { id: 'task-id', work_id: 'work-id', task_processed_number: 0 };
  const operations = [{
    type: 'REPLACE',
    context: { field: 'x_opencti_workflow_id', type: 'ATTRIBUTE', values: [], options: { eventName: 'approve' } },
  }];

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('should trigger the transition event on each element', async () => {
    vi.mocked(triggerWorkflowEvent).mockResolvedValue({ success: true });
    const callback = workflowTransitionOperationCallback(testContext, ADMIN_USER, task, operations);

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);

    expect(triggerWorkflowEvent).toHaveBeenCalledTimes(2);
    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'entity-1', 'approve', undefined, {}, undefined);
    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'entity-2', 'approve', undefined, {}, undefined);
    expect(updateTask).toHaveBeenCalledWith(testContext, 'task-id', { task_processed_number: 2 });
  });

  it('should give every element the comment and the organizations of the task', async () => {
    vi.mocked(triggerWorkflowEvent).mockResolvedValue({ success: true });
    const options = { eventName: 'approve', comment: '  Checked  ', shareOrganizationIds: ['org-share'], unshareOrganizationIds: ['org-unshare'] };
    const callback = workflowTransitionOperationCallback(testContext, ADMIN_USER, task, [{ ...operations[0], context: { ...operations[0].context, options } }]);

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);

    const runtimeParams = { shareOrganizationIds: ['org-share'], unshareOrganizationIds: ['org-unshare'] };
    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'entity-1', 'approve', 'Checked', runtimeParams, undefined);
    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'entity-2', 'approve', 'Checked', runtimeParams, undefined);
  });

  it('should give every element the closing reason of the task', async () => {
    vi.mocked(triggerWorkflowEvent).mockResolvedValue({ success: true });
    const options = { eventName: 'close', closingReason: ' false-positive ' };
    const callback = workflowTransitionOperationCallback(testContext, ADMIN_USER, task, [{ ...operations[0], context: { ...operations[0].context, options } }]);

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);

    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'entity-1', 'close', undefined, {}, 'false-positive');
    expect(triggerWorkflowEvent).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'entity-2', 'close', undefined, {}, 'false-positive');
  });

  it('should continue with the next elements when an element is not in an eligible state', async () => {
    vi.mocked(triggerWorkflowEvent)
      .mockResolvedValueOnce({ success: false, reason: 'Transition not allowed' })
      .mockResolvedValueOnce({ success: true });
    const callback = workflowTransitionOperationCallback(testContext, ADMIN_USER, task, operations);

    await callback([{ internal_id: 'entity-1' }, { internal_id: 'entity-2' }]);
    await callback.reportOnWork();

    expect(triggerWorkflowEvent).toHaveBeenCalledTimes(2);
    expect(reportExpectation).toHaveBeenCalledTimes(2);
    expect(reportExpectation).toHaveBeenNthCalledWith(1, testContext, ADMIN_USER, 'work-id', { error: 'Transition not allowed', source: 'entity-1' });
    expect(reportExpectation).toHaveBeenNthCalledWith(2, testContext, ADMIN_USER, 'work-id', undefined);
    expect(updateTask).toHaveBeenCalledWith(testContext, 'task-id', { task_processed_number: 2 });
  });
});

describe('taskList', () => {
  it('should wait for the callback to process the elements', async () => {
    vi.mocked(internalFindByIds).mockResolvedValueOnce([{ internal_id: 'entity-1' }] as any);
    let processed = false;
    const callback = async () => {
      await new Promise((resolve) => {
        setTimeout(resolve, 10);
      });
      processed = true;
    };

    await taskList(testContext, ADMIN_USER, { task_ids: ['entity-1'] }, callback);

    expect(processed).toBe(true);
  });

  it('should complete the list task when the callback fails, as before it was awaited', async () => {
    vi.mocked(internalFindByIds).mockResolvedValueOnce([{ internal_id: 'entity-1' }] as any);
    const callback = vi.fn().mockRejectedValue(new Error('queue unavailable'));

    await expect(taskList(testContext, ADMIN_USER, { id: 'task-id', task_ids: ['entity-1'] }, callback)).resolves.toBeUndefined();
    expect(callback).toHaveBeenCalledTimes(1);
  });
});

describe('taskHandlerGenerator: workflow status actions', () => {
  const statusBypassAction = { type: 'REPLACE', context: { field: 'x_opencti_workflow_id', type: 'ATTRIBUTE', values: ['status-id'], options: { applyTransitionActions: true } } };
  const transitionAction = { type: 'REPLACE', context: { field: 'x_opencti_workflow_id', type: 'ATTRIBUTE', values: [], options: { eventName: 'approve' } } };
  const addLabelAction = { type: 'ADD', context: { field: 'object-label', type: 'RELATION', values: ['label-id'] } };
  const buildTask = (actions: object[]) => ({
    id: 'task-id',
    type: 'LIST',
    initiator_id: ADMIN_USER.id,
    task_ids: ['entity-1'],
    task_expected_number: 1,
    task_processed_number: 0,
    connector_id: 'connector-456',
    work_id: 'work-id',
    actions,
  });

  beforeEach(() => {
    vi.mocked(resolveUserByIdFromCache).mockResolvedValue(ADMIN_USER as any);
    vi.mocked(internalFindByIds).mockResolvedValue([{ internal_id: 'entity-1', standard_id: 'report--1', entity_type: 'Report' }] as any);
    vi.mocked(setWorkflowStatus).mockResolvedValue({ success: true });
    vi.mocked(triggerWorkflowEvent).mockResolvedValue({ success: true });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('should route a status bypass to the workflow engine instead of the workers', async () => {
    await taskHandlerGenerator(testContext)(buildTask([statusBypassAction]));

    expect(setWorkflowStatus).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-1', 'status-id', true);
    expect(pushBundleToWorker).not.toHaveBeenCalled();
    expect(updateTask).toHaveBeenCalledWith(expect.anything(), 'task-id', { completed: true });
  });

  it('should route a transition to the workflow engine instead of the workers', async () => {
    await taskHandlerGenerator(testContext)(buildTask([transitionAction]));

    expect(triggerWorkflowEvent).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-1', 'approve', undefined, {}, undefined);
    expect(pushBundleToWorker).not.toHaveBeenCalled();
  });

  it('should send the comment and the organizations of a transition task to the workflow engine', async () => {
    const options = { eventName: 'approve', comment: 'Checked', shareOrganizationIds: ['org-share'] };
    await taskHandlerGenerator(testContext)(buildTask([{ ...transitionAction, context: { ...transitionAction.context, options } }]));

    expect(triggerWorkflowEvent).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'entity-1', 'approve', 'Checked', { shareOrganizationIds: ['org-share'] }, undefined);
  });

  it('should send the other actions of the task to the workers', async () => {
    await taskHandlerGenerator(testContext)(buildTask([statusBypassAction, addLabelAction]));

    expect(setWorkflowStatus).toHaveBeenCalledTimes(1);
    expect(pushBundleToWorker).toHaveBeenCalledTimes(1);
  });
});
