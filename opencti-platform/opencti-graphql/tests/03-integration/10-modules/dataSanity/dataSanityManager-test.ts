import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as sanityManagerConfigMock from '../../../../src/modules/dataSanity/dataSanity-operations';
import { dataSanityHandler } from '../../../../src/manager/dataSanityManager';
import { findDataSanityByOperationName, markOperationAsRunning, OPERATION_STOPPED_MESSAGE, setForceRun, stopOperation } from '../../../../src/modules/dataSanity/dataSanity-domain';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { ENTITY_TYPE_MALWARE } from '../../../../src/schema/stixDomainObject';
import convertDataSanityToStix from '../../../../src/modules/dataSanity/dataSanity-converter';
import type { StoreEntityDataSanity } from '../../../../src/modules/dataSanity/dataSanity-types';
import { ENTITY_TYPE_DATA_SANITY_EXECUTION } from '../../../../src/modules/dataSanity/dataSanity-types';
import { STIX_EXT_OCTI } from '../../../../src/types/stix-2-1-extensions';
import { updateAttribute } from '../../../../src/database/middleware';
import { utcDate } from '../../../../src/utils/format';
import { getAllEnabledManagers, registerManager } from '../../../../src/manager/managerModule';
import { wait } from '../../../../src/database/utils';
import * as conf from '../../../../src/config/conf';
import * as backfill from '../../../../src/database/short-id-backfill';
import { shortIdBackfill, shortIdBackfillDryRun } from '../../../../src/modules/dataSanity/operations/shortIdBackfill';

describe('Data sanity manager handler test coverage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(sanityManagerConfigMock, 'sanityOperationList').mockReturnValue([
      {
        identifier: 'mockRunOnceOperation',
        dryRun: async () => {
          return { impact: { total: 2, detail: { Malware: 2 } } };
        },
        operationRun: async () => {
          return { impact: { total: 2, detail: { Malware: 2 } } };
        },
        execution_type: 'run_once',
        description: '',
        display_name: '',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      }, {
        identifier: 'mockRunOnceOperationThatFails',
        dryRun: async () => {
          return { impact: { total: 2, detail: { Malware: 2 } } };
        },
        operationRun: async () => {
          throw Error('This is raising error - mockRunOnceOperationThatFails');
        },
        execution_type: 'run_once',
        description: '',
        display_name: '',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      },
    ]);
  });

  let runOnceFirstRunDate: Date;

  it('should on first run, execute new operations from the list', async () => {
    await dataSanityHandler();

    // Check run_once operation has been executed
    const runOnceOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperation');
    expect(runOnceOp).toBeDefined();
    expect(runOnceOp?.operation_name).toBe('mockRunOnceOperation');
    expect(runOnceOp?.last_execution_time).toBeGreaterThanOrEqual(0);
    expect(runOnceOp?.last_run_success).toBe(true);
    expect(runOnceOp?.force_run).toBe(false);
    if (runOnceOp?.last_run_date) {
      runOnceFirstRunDate = runOnceOp?.last_run_date;
    }
  });

  it('should on second run, not execute run once operations from the list', async () => {
    await dataSanityHandler();

    // Check run_once operation has NOT been re-executed
    const runOnceOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperation');
    expect(runOnceOp).toBeDefined();
    expect(runOnceOp?.last_run_date).toBe(runOnceFirstRunDate);
  });

  it('should force run of a run once script work', async () => {
    await setForceRun(testContext, ADMIN_USER, 'mockRunOnceOperation');
    const runOnceOpBefore = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperation');
    expect(runOnceOpBefore).toBeDefined();
    expect(runOnceOpBefore?.force_run).toBeTruthy();

    await dataSanityHandler();

    // Check run_once operation has been re-executed on demand
    const runOnceOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperation');
    expect(runOnceOp).toBeDefined();
    expect(runOnceOp?.force_run).toBeFalsy();
    expect(runOnceOp?.last_run_date).toBeDefined();
    expect(new Date(runOnceOp!.last_run_date).getTime()).toBeGreaterThan(new Date(runOnceFirstRunDate).getTime());
  });

  it('should operation with error be managed', async () => {
    // GIVEN a force run has been requested
    await setForceRun(testContext, ADMIN_USER, 'mockRunOnceOperationThatFails');
    // WHEN manager handler runs, no error throw but it's store in database instead
    await dataSanityHandler();

    // THEN
    const onDemandOpAfterRun = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperationThatFails');
    expect(onDemandOpAfterRun).toBeDefined();
    expect(onDemandOpAfterRun?.operation_name).toBe('mockRunOnceOperationThatFails');
    expect(onDemandOpAfterRun?.last_execution_time).toBeGreaterThanOrEqual(0);
    expect(onDemandOpAfterRun?.last_run_message).toBe('This is raising error - mockRunOnceOperationThatFails');
    expect(onDemandOpAfterRun?.force_run).toBe(false); // should be back to false
  });

  it('should not execute an operation already marked as running', async () => {
    const operationRun = vi.fn(async () => ({ impact: { total: 1, detail: { Malware: 1 } } }));
    vi.mocked(sanityManagerConfigMock.sanityOperationList).mockReturnValue([
      {
        identifier: 'mockAlreadyRunningOperation',
        dryRun: async () => ({ impact: { total: 1, detail: { Malware: 1 } } }),
        operationRun,
        execution_type: 'run_once',
        description: '',
        display_name: '',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      },
    ]);

    await markOperationAsRunning(testContext, ADMIN_USER, 'mockAlreadyRunningOperation');
    await dataSanityHandler();

    expect(operationRun).not.toHaveBeenCalled();
    const runningOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockAlreadyRunningOperation');
    expect(runningOp?.is_running).toBe(true);
  });

  it('should not execute a force_run operation already marked as running', async () => {
    const operationRun = vi.fn(async () => ({ impact: { total: 1, detail: { Malware: 1 } } }));
    vi.mocked(sanityManagerConfigMock.sanityOperationList).mockReturnValue([
      {
        identifier: 'mockForceRunWhileRunningOperation',
        dryRun: async () => ({ impact: { total: 1, detail: { Malware: 1 } } }),
        operationRun,
        execution_type: 'run_once',
        description: '',
        display_name: '',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      },
    ]);

    // GIVEN an operation currently running for which a force run is requested
    await markOperationAsRunning(testContext, ADMIN_USER, 'mockForceRunWhileRunningOperation');
    await setForceRun(testContext, ADMIN_USER, 'mockForceRunWhileRunningOperation');

    // WHEN the scheduler runs
    await dataSanityHandler();

    // THEN no concurrent execution is started and the running lock/force_run flag are preserved
    expect(operationRun).not.toHaveBeenCalled();
    const runningOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockForceRunWhileRunningOperation');
    expect(runningOp?.is_running).toBe(true);
    expect(runningOp?.force_run).toBe(true);
  });

  it('should execute an operation whose running lock is stale (last_run_date older than threshold)', async () => {
    const operationRun = vi.fn(async () => ({ impact: { total: 1, detail: { Malware: 1 } } }));
    vi.mocked(sanityManagerConfigMock.sanityOperationList).mockReturnValue([
      {
        identifier: 'mockStaleRunningOperation',
        dryRun: async () => ({ impact: { total: 1, detail: { Malware: 1 } } }),
        operationRun,
        execution_type: 'run_once',
        description: 'Operation that become stale',
        display_name: 'stale-op',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      },
    ]);

    // GIVEN an operation stuck as running since 25 hours ago (simulating a crashed node)
    await markOperationAsRunning(testContext, ADMIN_USER, 'mockStaleRunningOperation');
    const staleEntity = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockStaleRunningOperation');
    const twentyFiveHoursAgo = utcDate().subtract(25, 'hours').toISOString();
    await updateAttribute(testContext, ADMIN_USER, staleEntity!.internal_id, ENTITY_TYPE_DATA_SANITY_EXECUTION, [
      { key: 'last_run_date', value: [twentyFiveHoursAgo] },
    ]);

    // WHEN the scheduler runs
    await dataSanityHandler();

    // THEN the stale operation is executed again and the lock is released
    expect(operationRun).toHaveBeenCalledTimes(1);
    const executedOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockStaleRunningOperation');
    expect(executedOp?.is_running).toBe(false);
    expect(executedOp?.last_run_success).toBe(true);
  });

  it('should mark a running operation as done when it is stopped, and allow to run it again', async () => {
    const operationRun = vi.fn(async () => ({ impact: { total: 1, detail: { Malware: 1 } } }));
    vi.mocked(sanityManagerConfigMock.sanityOperationList).mockReturnValue([
      {
        identifier: 'mockStoppedOperation',
        dryRun: async () => ({ impact: { total: 1, detail: { Malware: 1 } } }),
        operationRun,
        execution_type: 'run_once',
        description: 'Operation that gets stopped manually',
        display_name: 'stopped-op',
        eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
      },
    ]);

    // GIVEN an operation currently running with a pending force run
    await markOperationAsRunning(testContext, ADMIN_USER, 'mockStoppedOperation');
    await setForceRun(testContext, ADMIN_USER, 'mockStoppedOperation');

    // WHEN it is stopped
    await stopOperation(testContext, ADMIN_USER, 'mockStoppedOperation');

    // THEN it is marked as done: no running lock, no pending force run
    const stoppedOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockStoppedOperation');
    expect(stoppedOp?.is_running).toBe(false);
    expect(stoppedOp?.force_run).toBe(false);
    expect(stoppedOp?.last_run_success).toBe(false);
    expect(stoppedOp?.last_run_message).toBe(OPERATION_STOPPED_MESSAGE);

    // AND the scheduler does not re-execute it by itself (already executed)
    await dataSanityHandler();
    expect(operationRun).not.toHaveBeenCalled();

    // AND it can be triggered again through a force run
    await setForceRun(testContext, ADMIN_USER, 'mockStoppedOperation');
    await dataSanityHandler();
    expect(operationRun).toHaveBeenCalledTimes(1);
    const reRunOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockStoppedOperation');
    expect(reRunOp?.is_running).toBe(false);
    expect(reRunOp?.force_run).toBe(false);
    expect(reRunOp?.last_run_success).toBe(true);
  });

  it('should throw an error when stopping an unknown operation', async () => {
    await expect(stopOperation(testContext, ADMIN_USER, 'mockUnknownOperation'))
      .rejects.toThrowError('Unknown sanity operation: mockUnknownOperation');
  });

  it('should convert a DataSanity entity to STIX format', async () => {
    const runOnceOp = await findDataSanityByOperationName(testContext, ADMIN_USER, 'mockRunOnceOperation');
    expect(runOnceOp).toBeDefined();

    const result = convertDataSanityToStix(runOnceOp as StoreEntityDataSanity);

    // Core STIX properties
    expect(result.type).toBe('datasanityexecution');
    expect(result.id).toBeDefined();

    // All domain-specific fields are mapped correctly
    expect(result.operation_name).toBe('mockRunOnceOperation');
    expect(result.last_run_date).toBe(runOnceOp!.last_run_date);
    expect(result.last_execution_time).toBe(runOnceOp!.last_execution_time);
    expect(result.last_run_success).toBe(true);
    expect(result.last_run_message).toBeDefined();
    expect(result.last_run_output).toBeDefined();

    // STIX extension structure
    expect(result.extensions).toBeDefined();
    expect(result.extensions[STIX_EXT_OCTI]).toBeDefined();
    expect(result.extensions[STIX_EXT_OCTI].extension_type).toBe('new-sdo');
  });
});

describe('RFC-OCTI-0025 Periodic data sanity operations', () => {
  const OPERATION = 'mockPeriodicOperation';
  const operationRun = vi.fn();
  const loadExecution = () => findDataSanityByOperationName(testContext, ADMIN_USER, OPERATION);

  beforeEach(() => {
    operationRun.mockReset();
    operationRun.mockResolvedValue({ impact: { total: 1, detail: { Malware: 1 } } });
    vi.spyOn(sanityManagerConfigMock, 'sanityOperationList').mockReturnValue([{
      identifier: OPERATION,
      dryRun: async () => ({ impact: { total: 0, detail: {} } }),
      operationRun,
      execution_type: 'periodic',
      description: '',
      display_name: '',
      eligibleEntityTypes: [ENTITY_TYPE_MALWARE],
    }]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('TST-074 should run at every pass and record its state', async () => {
    await dataSanityHandler();
    const first = await loadExecution();
    expect(first?.last_run_success).toBe(true);
    expect(first?.last_run_message).toBe('');
    expect(first?.is_running).toBe(false);

    operationRun.mockRejectedValueOnce(new Error('pass failed'));
    await dataSanityHandler();
    const second = await loadExecution();
    expect(second?.last_run_success).toBe(false);
    expect(second?.last_run_message).toBe('pass failed');
    expect(new Date(second!.last_run_date).getTime()).toBeGreaterThan(new Date(first!.last_run_date).getTime());

    await dataSanityHandler();
    expect((await loadExecution())?.last_run_success).toBe(true);
    expect(operationRun).toHaveBeenCalledTimes(3);
  });

  it('TST-074 should serve a requested run once', async () => {
    await setForceRun(testContext, ADMIN_USER, OPERATION);
    expect((await loadExecution())?.force_run).toBe(true);
    await dataSanityHandler();
    expect(operationRun).toHaveBeenCalledTimes(1);
    expect((await loadExecution())?.force_run).toBe(false);
  });

  it('TST-074 should cancel an unserved request on stop, and still run the next passes', async () => {
    await setForceRun(testContext, ADMIN_USER, OPERATION);
    await stopOperation(testContext, ADMIN_USER, OPERATION);
    const stopped = await loadExecution();
    expect(stopped?.force_run).toBe(false);
    expect(stopped?.last_run_success).toBe(false);
    await dataSanityHandler();
    expect(operationRun).toHaveBeenCalledTimes(1);
    expect((await loadExecution())?.last_run_success).toBe(true);
  });

  it('TST-074 should not interrupt a pass in progress on stop', async () => {
    let ended = false;
    operationRun.mockImplementationOnce(async (_context, signal?: AbortSignal) => {
      await stopOperation(testContext, ADMIN_USER, OPERATION);
      expect((await loadExecution())?.last_run_success).toBe(false);
      signal?.throwIfAborted();
      ended = true;
      return { impact: { total: 1, detail: { Malware: 1 } } };
    });
    await dataSanityHandler({ signal: new AbortController().signal });
    expect(ended).toBe(true);
    expect((await loadExecution())?.last_run_success).toBe(true);
  });

  it('TST-063 should run on one node at a time, with the signal of the manager lock', async () => {
    const definition = getAllEnabledManagers().find(({ manager }) => manager.id === 'DATA_SANITY_MANAGER')!.manager;
    let running = 0;
    let maxRunning = 0;
    operationRun.mockImplementation(async (_context, signal?: AbortSignal) => {
      expect(signal).toBeInstanceOf(AbortSignal);
      running += 1;
      maxRunning = Math.max(maxRunning, running);
      await wait(500);
      running -= 1;
      return { impact: { total: 0, detail: {} } };
    });
    // Two nodes: two instances of the manager on the same lock
    const nodeIds = ['DATA_SANITY_MANAGER_NODE_1', 'DATA_SANITY_MANAGER_NODE_2'];
    nodeIds.forEach((id) => registerManager({ ...definition, id, cronSchedulerHandler: { ...definition.cronSchedulerHandler!, interval: 100 } }));
    const nodes = getAllEnabledManagers().filter(({ manager }) => nodeIds.includes(manager.id));
    expect(nodes).toHaveLength(2);
    await Promise.all(nodes.map((node) => node.start()));
    await wait(2000);
    await Promise.all(nodes.map((node) => node.shutdown()));
    expect(operationRun).toHaveBeenCalled();
    expect(maxRunning).toBe(1);
    expect((await loadExecution())?.last_run_success).toBe(true);
  });

  it('TST-064 should do nothing while the feature flag is off, a requested run included', async () => {
    const backfillSpy = vi.spyOn(backfill, 'backfillShortIds').mockResolvedValue({ RFT: { numbered: 2, batches: 1, stopped: false } });
    const countSpy = vi.spyOn(backfill, 'countUnnumbered').mockResolvedValue(0);
    const flagSpy = vi.spyOn(conf, 'isFeatureEnabled').mockReturnValue(false);
    operationRun.mockImplementation(shortIdBackfill);
    await setForceRun(testContext, ADMIN_USER, OPERATION);
    await dataSanityHandler();
    expect(await shortIdBackfillDryRun(testContext)).toEqual({ impact: { total: 0, detail: {} } });
    expect(backfillSpy).not.toHaveBeenCalled();
    expect(countSpy).not.toHaveBeenCalled();
    expect((await loadExecution())?.force_run).toBe(false);

    // Flag on: the next pass numbers the entities
    flagSpy.mockReturnValue(true);
    await dataSanityHandler();
    expect(backfillSpy).toHaveBeenCalledTimes(1);
    expect(JSON.parse((await loadExecution())!.last_run_output!)).toEqual({ impact: { total: 2, detail: { 'Case-Rft': 2 } } });
  });
});
