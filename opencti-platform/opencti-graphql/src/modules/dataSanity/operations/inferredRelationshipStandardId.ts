import conf, { logApp } from '../../../config/conf';
import { DatabaseError } from '../../../config/errors';
import { elGetTask, elListRunningTasks, elRawCount, elRawUpdateByQuery } from '../../../database/engine';
import { INDEX_INFERRED_RELATIONSHIPS, READ_INDEX_INFERRED_RELATIONSHIPS, waitInSec } from '../../../database/utils';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../schema/general';
import { getInferredStandardIdPrefix } from '../../../schema/identifier';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../schema/stixSightingRelationship';
import type { SanityOperationRunOutput } from '../dataSanity-operations';
import { resolvePositiveNumberConf } from '../dataSanity-utils';

const message = '[DATA_SANITY_MANAGER][inferredRelationshipStandardId]';

const REQUESTS_PER_SECOND_CONF_KEY = 'data_sanity_manager:inferred_standard_id_requests_per_second';
const DEFAULT_REQUESTS_PER_SECOND = 1000;
const UNTHROTTLED = -1;
const MAX_PASSES = 3;
const TASK_POLL_INTERVAL_SEC = 5;
const PROGRESS_LOG_EVERY_POLLS = 12;

export const INFERRED_STANDARD_ID_TYPES = [ABSTRACT_STIX_CORE_RELATIONSHIP, STIX_SIGHTING_RELATIONSHIP];

const NEEDS_REWRITE_SCRIPT = 'def internalId = doc[\'internal_id.keyword\']; def standardId = doc[\'standard_id.keyword\']; '
  + 'return internalId.size() > 0 && (standardId.size() == 0 || standardId.value != params.prefix + \'--\' + internalId.value);';

const REWRITE_STATEMENT = 'ctx._source.standard_id = standardId';
const REWRITE_SCRIPT = 'def standardId = params.prefix + \'--\' + ctx._source.internal_id; '
  + `if (ctx._source.internal_id == null || ctx._source.standard_id == standardId) { ctx.op = 'noop'; } else { ${REWRITE_STATEMENT}; }`;

export const resolveRequestsPerSecond = (configuredValue: unknown): number => {
  if (Number(configuredValue) === UNTHROTTLED) {
    return UNTHROTTLED;
  }
  return resolvePositiveNumberConf(REQUESTS_PER_SECOND_CONF_KEY, configuredValue, DEFAULT_REQUESTS_PER_SECOND);
};

const REQUESTS_PER_SECOND = resolveRequestsPerSecond(conf.get(REQUESTS_PER_SECOND_CONF_KEY));

// Only the documents whose standard_id is not built from their internal_id yet
const needsRewriteQuery = (type: string) => ({
  bool: {
    filter: [
      {
        bool: {
          should: [
            { term: { 'entity_type.keyword': type } },
            { term: { 'parent_types.keyword': type } },
          ],
          minimum_should_match: 1,
        },
      },
      { script: { script: { source: NEEDS_REWRITE_SCRIPT, params: { prefix: getInferredStandardIdPrefix(type) } } } },
    ],
  },
});

const waitForTaskCompletion = async (taskId: string, type: string) => {
  let polls = 0;
  let taskStatus = await elGetTask(taskId);
  while (!taskStatus.completed) {
    await waitInSec(TASK_POLL_INTERVAL_SEC);
    polls += 1;
    taskStatus = await elGetTask(taskId);
    if (polls % PROGRESS_LOG_EVERY_POLLS === 0) {
      const { total, updated } = taskStatus.task.status;
      logApp.info(`${message} > ${type} task ${taskId} in progress`, { updated, total });
    }
  }
  return taskStatus;
};

const waitForTaskResponse = async (taskId: string, type: string) => {
  const taskStatus = await waitForTaskCompletion(taskId, type);
  if (taskStatus.error || !taskStatus.response) {
    throw DatabaseError('Inferred standard_id rewrite task failed', { taskId, cause: taskStatus.error });
  }
  if (taskStatus.response.canceled) {
    throw DatabaseError('Inferred standard_id rewrite task was cancelled, request a new run', { taskId, reason: taskStatus.response.canceled });
  }
  // A timed out task stops early: the documents left keep their former standard_id
  if (taskStatus.response.timed_out) {
    throw DatabaseError('Inferred standard_id rewrite task timed out, request a new run', { taskId, updated: taskStatus.response.updated });
  }
  return taskStatus.response;
};

// A run stopped or interrupted by a restart leaves its engine task running: wait for it instead of starting a second one
const waitForPreviousTasks = async (type: string) => {
  const prefix = getInferredStandardIdPrefix(type);
  const tasks = await elListRunningTasks('*byquery');
  const previousTasks = tasks.filter(({ description }) => description.includes(INDEX_INFERRED_RELATIONSHIPS)
    && description.includes(REWRITE_STATEMENT) && description.includes(`prefix=${prefix}`));
  for (let index = 0; index < previousTasks.length; index += 1) {
    logApp.info(`${message} > ${type} waiting for a previous task still running`, { task: previousTasks[index].id });
    await waitForTaskCompletion(previousTasks[index].id, type);
  }
};

export const rewriteInferredStandardIds = async (type: string, requestsPerSecond = REQUESTS_PER_SECOND): Promise<number> => {
  await waitForPreviousTasks(type);
  let updated = 0;
  // A rule writing the same relationship during the pass makes a version conflict: the next pass only reads what is left
  for (let pass = 1; pass <= MAX_PASSES; pass += 1) {
    // No retry: a retried request could start a second task on the same documents
    const { task } = await elRawUpdateByQuery({
      index: READ_INDEX_INFERRED_RELATIONSHIPS,
      refresh: true,
      conflicts: 'proceed',
      requests_per_second: requestsPerSecond,
      wait_for_completion: false,
      body: {
        script: { source: REWRITE_SCRIPT, params: { prefix: getInferredStandardIdPrefix(type) } },
        query: needsRewriteQuery(type),
      },
    }, { retry: false });
    logApp.info(`${message} > ${type} pass ${pass} started`, { task, requests_per_second: requestsPerSecond });
    const response = await waitForTaskResponse(task, type);
    if (response.failures?.length > 0) {
      throw DatabaseError('Inferred standard_id rewrite failed', { type, failures: response.failures.slice(0, 5) });
    }
    updated += response.updated;
    logApp.info(`${message} > ${type} pass ${pass} done`, { updated: response.updated, noops: response.noops, version_conflicts: response.version_conflicts });
    if (response.version_conflicts === 0) {
      return updated;
    }
  }
  throw DatabaseError('Inferred standard_id rewrite still has version conflicts, request a new run', { type, passes: MAX_PASSES, updated });
};

export const inferredRelationshipStandardIdDryRun = async (): Promise<SanityOperationRunOutput> => {
  let total = 0;
  const detail: Record<string, number> = {};
  for (const type of INFERRED_STANDARD_ID_TYPES) {
    const count = await elRawCount({ index: READ_INDEX_INFERRED_RELATIONSHIPS, body: { query: needsRewriteQuery(type) } }, { failOnShardFailures: true });
    detail[type] = count;
    total += count;
  }
  return { impact: { total, detail } };
};

export const inferredRelationshipStandardId = async (): Promise<SanityOperationRunOutput> => {
  let total = 0;
  const detail: Record<string, number> = {};
  const failedTypes: string[] = [];
  for (const type of INFERRED_STANDARD_ID_TYPES) {
    try {
      const updated = await rewriteInferredStandardIds(type);
      detail[type] = updated;
      total += updated;
    } catch (err) {
      failedTypes.push(type);
      logApp.warn(`${message} > ${type} rewrite failed`, { cause: err });
    }
  }
  if (failedTypes.length > 0) {
    throw DatabaseError('Inferred standard_id rewrite failed, request a new run', { failed_types: failedTypes, updated: detail });
  }
  return { impact: { total, detail } };
};
