import { beforeEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../src/config/conf';
import { dataSanityForceRunHandler, dataSanityListHandler } from '../../../src/manager/dataSanityManager';
import { findForceRunOperations, getOperationSkipReason, markOperationAsExecuted, markOperationAsRunning } from '../../../src/modules/dataSanity/dataSanity-domain';
import { sanityOperationList } from '../../../src/modules/dataSanity/dataSanity-operations';

vi.mock('../../../src/modules/dataSanity/dataSanity-domain', () => ({
  findForceRunOperations: vi.fn().mockResolvedValue([]),
  getOperationSkipReason: vi.fn(),
  getRunningLockSkipReason: vi.fn(),
  markOperationAsExecuted: vi.fn(),
  markOperationAsRunning: vi.fn(),
}));

vi.mock('../../../src/modules/dataSanity/dataSanity-operations', () => ({
  sanityOperationList: vi.fn(),
}));

const operationRun = vi.fn();
const operation = { identifier: 'mockOperation', execution_type: 'recurring', operationRun, dryRun: vi.fn() };

/**
 * Two different failures used to share one catch here: the operation failing, and the write that
 * records its outcome failing. Only the second is actionable — the operation's own failure is
 * persisted and surfaced in the UI, while a failed result write leaves the operation flagged as
 * running, so every later pass skips it over the running lock. The recovery write was also
 * `.catch(() => {})`, which swallowed exactly that.
 */
describe('Data sanity manager failure severity', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (sanityOperationList as any).mockReturnValue([operation]);
    (getOperationSkipReason as any).mockResolvedValue(undefined);
    (markOperationAsRunning as any).mockResolvedValue(undefined);
    (markOperationAsExecuted as any).mockResolvedValue(undefined);
  });

  it('should report a failing operation as a warning and still record the outcome', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    const logAppWarnSpy = vi.spyOn(logApp, 'warn');
    operationRun.mockRejectedValue(new Error('operation blew up'));

    await dataSanityListHandler({} as any, {} as any);

    expect(logAppWarnSpy).toHaveBeenCalledTimes(1);
    expect(logAppWarnSpy.mock.calls[0][0]).toContain('Data sanity operation failed');
    expect(logAppErrorSpy, 'A reported operation failure is not an application error.').not.toHaveBeenCalled();
    // The outcome still reaches the database, which is why warn is enough.
    const executedCall = (markOperationAsExecuted as any).mock.calls[0];
    expect(executedCall[4], 'success flag').toBe(false);
    expect(executedCall[5], 'run message').toBe('operation blew up');
  });

  it('should report a failure to record the result as an error', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    const logAppWarnSpy = vi.spyOn(logApp, 'warn');
    operationRun.mockResolvedValue({ some: 'output' });
    (markOperationAsExecuted as any).mockRejectedValue(new Error('elastic is down'));

    await dataSanityListHandler({} as any, {} as any);

    expect(logAppErrorSpy).toHaveBeenCalledTimes(1);
    expect(logAppErrorSpy.mock.calls[0][0]).toContain('result could not be recorded');
    expect(logAppWarnSpy, 'The operation itself succeeded.').not.toHaveBeenCalled();
  });

  it('should report an error when the result of a failed operation cannot be recorded either', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    const logAppWarnSpy = vi.spyOn(logApp, 'warn');
    operationRun.mockRejectedValue(new Error('operation blew up'));
    (markOperationAsExecuted as any).mockRejectedValue(new Error('elastic is down'));

    await dataSanityListHandler({} as any, {} as any);

    // Both halves are reported, at their own level. The old code silently swallowed the second.
    expect(logAppWarnSpy).toHaveBeenCalledTimes(1);
    expect(logAppErrorSpy).toHaveBeenCalledTimes(1);
    expect(logAppErrorSpy.mock.calls[0][0]).toContain('result could not be recorded');
  });

  it('should log nothing above info when the operation completes and is recorded', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    const logAppWarnSpy = vi.spyOn(logApp, 'warn');
    operationRun.mockResolvedValue({ some: 'output' });

    await dataSanityListHandler({} as any, {} as any);

    expect(markOperationAsExecuted).toHaveBeenCalledTimes(1);
    expect((markOperationAsExecuted as any).mock.calls[0][4], 'success flag').toBe(true);
    expect(logAppErrorSpy).not.toHaveBeenCalled();
    expect(logAppWarnSpy).not.toHaveBeenCalled();
  });
});

describe('Data sanity manager periodic operations', () => {
  const output = { impact: { total: 1, detail: { Report: 1 } } };
  const dryRun = vi.fn();
  const periodic = { identifier: 'mockPeriodic', execution_type: 'periodic', operationRun, dryRun };

  beforeEach(() => {
    vi.resetAllMocks();
    (sanityOperationList as any).mockReturnValue([periodic]);
    // What a run_once operation already executed would answer
    (getOperationSkipReason as any).mockResolvedValue('operation has already been executed');
    operationRun.mockResolvedValue(output);
    dryRun.mockResolvedValue(output);
  });

  it('should run at every pass with the signal of the lock, without running flag', async () => {
    const { signal } = new AbortController();
    await dataSanityListHandler({} as any, {} as any, signal);
    await dataSanityListHandler({} as any, {} as any, signal);

    expect(operationRun).toHaveBeenCalledTimes(2);
    expect(operationRun).toHaveBeenCalledWith({}, signal);
    expect(dryRun).not.toHaveBeenCalled();
    expect(markOperationAsRunning).not.toHaveBeenCalled();
    expect(markOperationAsExecuted).toHaveBeenCalledTimes(2);
    expect((markOperationAsExecuted as any).mock.calls[0].slice(4)).toEqual([true, '', output]);
  });

  it('should call the dry run when the operation has no run', async () => {
    (sanityOperationList as any).mockReturnValue([{ ...periodic, operationRun: undefined }]);
    await dataSanityListHandler({} as any, {} as any);

    expect(dryRun).toHaveBeenCalledTimes(1);
    expect((markOperationAsExecuted as any).mock.calls[0].slice(4)).toEqual([true, '', output]);
  });

  it('should record a failed pass and run again at the next one', async () => {
    operationRun.mockRejectedValueOnce(new Error('lock lost'));
    await dataSanityListHandler({} as any, {} as any);
    await dataSanityListHandler({} as any, {} as any);

    expect((markOperationAsExecuted as any).mock.calls.map((call: any[]) => call.slice(4, 6))).toEqual([[false, 'lock lost'], [true, '']]);
  });

  it('should not start when the lock is already lost', async () => {
    const controller = new AbortController();
    controller.abort();
    await dataSanityListHandler({} as any, {} as any, controller.signal);

    expect(operationRun).not.toHaveBeenCalled();
    expect(markOperationAsExecuted).not.toHaveBeenCalled();
  });

  it('should leave a requested run to the pass', async () => {
    (findForceRunOperations as any).mockResolvedValue([{ operation_name: periodic.identifier, force_run: true }]);
    await dataSanityForceRunHandler({} as any);

    expect(operationRun).not.toHaveBeenCalled();
  });
});
