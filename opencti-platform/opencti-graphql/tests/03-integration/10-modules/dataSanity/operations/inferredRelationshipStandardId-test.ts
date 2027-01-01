import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import {
  inferredRelationshipStandardId,
  inferredRelationshipStandardIdDryRun,
  rewriteInferredStandardIds,
} from '../../../../../src/modules/dataSanity/operations/inferredRelationshipStandardId';
import { SYSTEM_USER } from '../../../../../src/utils/access';
import { testContext } from '../../../../utils/testQuery';
import { elBulk, elDelete, elDeleteIndices, elGetTask, elIndex, elListRunningTasks, elLoadById, elRawUpdateByQuery } from '../../../../../src/database/engine';
import { ES_INDEX_PREFIX, inferIndexFromConceptType, waitInSec } from '../../../../../src/database/utils';
import { getParentTypes } from '../../../../../src/schema/schemaUtils';
import { generateInferredStandardId } from '../../../../../src/schema/identifier';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../../../src/schema/general';
import { RELATION_TARGETS } from '../../../../../src/schema/stixCoreRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../../../src/schema/stixSightingRelationship';
import { RELATION_OBJECT } from '../../../../../src/schema/stixRefRelationship';
import { markOperationAsExecuted } from '../../../../../src/modules/dataSanity/dataSanity-domain';
import { lockResources } from '../../../../../src/lock/master-lock';
import conf from '../../../../../src/config/conf';

describe('Operation inferredRelationshipStandardId coverage', () => {
  // Documents are indexed directly to reproduce data created before the fix: an inferred relationship
  // with the same standard_id as a direct one. Raw documents emit no stream event.
  const fromId = uuidv4();
  const toId = uuidv4();
  const now = new Date().toISOString();

  const buildRelation = (type: string, inferred: boolean, standardId?: string) => {
    const internalId = uuidv4();
    return {
      index: inferIndexFromConceptType(type, inferred),
      doc: {
        internal_id: internalId,
        id: internalId,
        ...(standardId ? { standard_id: standardId } : {}),
        entity_type: type,
        relationship_type: type,
        parent_types: getParentTypes(type),
        base_type: 'RELATION',
        created_at: now,
        updated_at: now,
        x_opencti_stix_ids: [],
        connections: [
          { internal_id: fromId, name: 'REGRESSION-19745 from', role: `${type}_from`, types: ['Intrusion-Set'] },
          { internal_id: toId, name: 'REGRESSION-19745 to', role: `${type}_to`, types: ['Sector'] },
        ],
      },
    };
  };

  const sharedRelationshipId = `relationship--${uuidv4()}`;
  const sharedSightingId = `sighting--${uuidv4()}`;
  const refStandardId = `relationship-meta--${uuidv4()}`;
  const directRelationship = buildRelation(RELATION_TARGETS, false, sharedRelationshipId);
  const inferredRelationship = buildRelation(RELATION_TARGETS, true, sharedRelationshipId);
  const directSighting = buildRelation(STIX_SIGHTING_RELATIONSHIP, false, sharedSightingId);
  const inferredSighting = buildRelation(STIX_SIGHTING_RELATIONSHIP, true, sharedSightingId);
  const inferredRef = buildRelation(RELATION_OBJECT, true, refStandardId);
  const inferredWithoutStandardId = buildRelation(RELATION_TARGETS, true);
  const allDocuments = [directRelationship, inferredRelationship, directSighting, inferredSighting, inferredRef, inferredWithoutStandardId];

  beforeAll(async () => {
    // The data sanity manager runs in the background of the test platform: keep it from rewriting these documents during the test.
    // Marking the operation as executed only stops the passes that read it afterwards. Each pass runs under the manager lock:
    // taking it waits for a pass in progress to end, and the next pass starts after the mark and skips the operation.
    // A pass runs every operation in turn: allow up to 2 minutes for it (480 retries of app:concurrency:retry_delay, 250 ms).
    const managerLock = await lockResources([conf.get('data_sanity_manager:lock_key') || 'data_sanity_manager_lock'], { retryCount: 480 });
    try {
      await markOperationAsExecuted(testContext, SYSTEM_USER, 'inferredRelationshipStandardId', 0, true, '');
    } finally {
      await managerLock.unlock();
    }
    for (let i = 0; i < allDocuments.length; i += 1) {
      await elIndex(allDocuments[i].index, allDocuments[i].doc);
    }
  }, 180000); // Vitest stops a hook after 10 s by default, less than a manager pass can last

  afterAll(async () => {
    for (let i = 0; i < allDocuments.length; i += 1) {
      await elDelete(allDocuments[i].index, allDocuments[i].doc.internal_id).catch(() => {});
    }
  });

  it('should fail to load a standard_id shared by a direct and an inferred relationship', async () => {
    await expect(elLoadById(testContext, SYSTEM_USER, sharedRelationshipId)).rejects.toThrow('Id loading expect only one response');
  });

  it('should count only the inferred relationships and sightings not rewritten yet in the dry run', async () => {
    const result = await inferredRelationshipStandardIdDryRun();
    expect(result).toEqual({ impact: { total: 3, detail: { [ABSTRACT_STIX_CORE_RELATIONSHIP]: 2, [STIX_SIGHTING_RELATIONSHIP]: 1 } } });
  });

  it('should rewrite the standard_id of inferred relationships only', async () => {
    const updated = await rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP);
    expect(updated).toBe(2);
    const inferredId = inferredRelationship.doc.internal_id;
    const inferred = await elLoadById(testContext, SYSTEM_USER, inferredId);
    expect(inferred?.standard_id).toBe(generateInferredStandardId(RELATION_TARGETS, inferredId));
    expect(inferred?.x_opencti_stix_ids).toEqual([]);
    const direct = await elLoadById(testContext, SYSTEM_USER, sharedRelationshipId);
    expect(direct?.internal_id).toBe(directRelationship.doc.internal_id);
    const ref = await elLoadById(testContext, SYSTEM_USER, inferredRef.doc.internal_id);
    expect(ref?.standard_id).toBe(refStandardId);
    const withoutStandardIdId = inferredWithoutStandardId.doc.internal_id;
    const withoutStandardId = await elLoadById(testContext, SYSTEM_USER, withoutStandardIdId);
    expect(withoutStandardId?.standard_id).toBe(generateInferredStandardId(RELATION_TARGETS, withoutStandardIdId));
  });

  it('should rewrite the standard_id of inferred sightings', async () => {
    const updated = await rewriteInferredStandardIds(STIX_SIGHTING_RELATIONSHIP);
    expect(updated).toBe(1);
    const inferredId = inferredSighting.doc.internal_id;
    const inferred = await elLoadById(testContext, SYSTEM_USER, inferredId);
    expect(inferred?.standard_id).toBe(generateInferredStandardId(STIX_SIGHTING_RELATIONSHIP, inferredId));
    const direct = await elLoadById(testContext, SYSTEM_USER, sharedSightingId);
    expect(direct?.internal_id).toBe(directSighting.doc.internal_id);
  });

  it('should find nothing left and change nothing when the operation runs again', async () => {
    const emptyImpact = { impact: { total: 0, detail: { [ABSTRACT_STIX_CORE_RELATIONSHIP]: 0, [STIX_SIGHTING_RELATIONSHIP]: 0 } } };
    expect(await inferredRelationshipStandardIdDryRun()).toEqual(emptyImpact);
    expect(await inferredRelationshipStandardId()).toEqual(emptyImpact);
  });
});

describe('Engine running tasks listing', () => {
  // 5 documents updated one by one at 1 per second: the task runs a few seconds, then completes on its own.
  // The scratch index does not match the platform index prefix.
  const scratchIndex = `scratch_${ES_INDEX_PREFIX}_running_tasks`;

  afterAll(async () => {
    await elDeleteIndices([scratchIndex]);
  });

  it('should list an update-by-query task with its index in the description', async () => {
    const body = Array.from({ length: 5 }, (_, i) => [{ index: { _index: scratchIndex, _id: `doc-${i}` } }, { name: `doc-${i}` }]).flat();
    await elBulk(testContext, { refresh: true, body });
    const { task } = await elRawUpdateByQuery({
      index: scratchIndex,
      scroll_size: 1,
      requests_per_second: 1,
      wait_for_completion: false,
      conflicts: 'proceed',
      body: { script: { source: 'ctx._source.name = params.name', params: { name: 'renamed' } } },
    }, { retry: false });
    const running = await elListRunningTasks('*byquery');
    const listed = running.find((runningTask) => runningTask.id === task);
    expect(listed?.description).toContain(scratchIndex);
    expect(listed?.description).toContain('params={name=renamed}');
    let taskStatus = await elGetTask(task);
    for (let i = 0; i < 30 && !taskStatus.completed; i += 1) {
      await waitInSec(1);
      taskStatus = await elGetTask(task);
    }
    expect(taskStatus.completed).toBe(true);
    expect(taskStatus.response.updated).toBe(5);
  });
});
