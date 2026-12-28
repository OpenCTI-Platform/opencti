import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-session-domain', () => ({
  applyConfigPresetImportRunEvent: vi.fn(async () => true),
}));
vi.mock('../../../../../src/modules/configPreset/import/configPreset-import-running', () => ({
  updateConfigPresetImportRunning: vi.fn(async () => undefined),
}));

import { logApp } from '../../../../../src/config/conf';
import { applyConfigPresetImportRunEvent } from '../../../../../src/modules/configPreset/import/configPreset-import-session-domain';
import { updateConfigPresetImportRunning } from '../../../../../src/modules/configPreset/import/configPreset-import-running';
import { createConfigPresetImportResultWriter } from '../../../../../src/modules/configPreset/import/configPreset-import-result-writer';
import type { ConfigPresetImportItemResult } from '../../../../../src/modules/configPreset/import/configPreset-import-session';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const STARTED_AT = '2026-12-04T10:00:00.000Z';
const result = (i: number): ConfigPresetImportItemResult => ({ type: 'labels', key: `label-${i}`, status: 'CREATED', reason: null });
// A batch size that never triggers on its own and a delay that never comes, unless a test says otherwise
const NEVER = { batchSize: 1000, batchMs: 3_600_000 };

// The keys of each batch written in the session, in the order of the writes
const writtenBatches = () => vi.mocked(applyConfigPresetImportRunEvent).mock.calls
  .map(([, , , , payload]) => (payload as { results: ConfigPresetImportItemResult[] }).results.map(({ key }) => key));
const writtenKeys = () => writtenBatches().flat();

describe('Config preset import: the results writer', () => {
  beforeEach(() => {
    vi.mocked(applyConfigPresetImportRunEvent).mockReset().mockResolvedValue(true);
    vi.mocked(updateConfigPresetImportRunning).mockReset().mockResolvedValue(undefined);
  });

  it('writes one batch once enough results are ready, with the running record at the number written', async () => {
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, { ...NEVER, batchSize: 3 });
    await writer.set(0, result(0));
    await writer.set(1, result(1));
    expect(applyConfigPresetImportRunEvent).not.toHaveBeenCalled();
    await writer.set(2, result(2));
    expect(writtenBatches()).toEqual([['label-0', 'label-1', 'label-2']]);
    expect(applyConfigPresetImportRunEvent).toHaveBeenCalledWith(context, user, STARTED_AT, 'ITEM_PROCESSED', expect.anything());
    expect(updateConfigPresetImportRunning).toHaveBeenCalledWith(user, STARTED_AT, 3);
    expect(writer.stats.writes).toBe(1);
  });

  it('writes what is ready once the delay since the last write has passed', async () => {
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, { batchSize: 1000, batchMs: 0 });
    await writer.set(0, result(0));
    await writer.set(1, result(1));
    expect(writtenBatches()).toEqual([['label-0'], ['label-1']]);
  });

  it('keeps the order of the items: a result after a hole waits for the item before it', async () => {
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, { ...NEVER, batchSize: 1 });
    await writer.set(1, result(1));
    await writer.set(2, result(2));
    await writer.flush();
    expect(applyConfigPresetImportRunEvent).not.toHaveBeenCalled();
    expect(writer.count()).toBe(2);
    await writer.set(0, result(0));
    expect(writtenKeys()).toEqual(['label-0', 'label-1', 'label-2']);
    expect(updateConfigPresetImportRunning).toHaveBeenLastCalledWith(user, STARTED_AT, 3);
  });

  it('writes one batch at a time: the next one starts once the one in flight ended', async () => {
    let release: () => void = () => {};
    const events: string[] = [];
    vi.mocked(applyConfigPresetImportRunEvent).mockImplementationOnce(async () => {
      events.push('first:start');
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      events.push('first:end');
      return true;
    }).mockImplementationOnce(async () => {
      events.push('second:start');
      return true;
    });
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, NEVER);
    await writer.set(0, result(0));
    const first = writer.flush();
    await writer.set(1, result(1));
    const second = writer.flush();
    await new Promise((resolve) => {
      setTimeout(resolve, 10);
    });
    expect(events).toEqual(['first:start']);
    release();
    await Promise.all([first, second]);
    expect(events).toEqual(['first:start', 'first:end', 'second:start']);
    expect(writtenBatches()).toEqual([['label-0'], ['label-1']]);
  });

  it('throws a failed write to its caller, never sends the batch again, and writes the next ones', async () => {
    vi.mocked(applyConfigPresetImportRunEvent).mockRejectedValueOnce(new Error('redis down'));
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, { ...NEVER, batchSize: 1 });
    await expect(writer.set(0, result(0))).rejects.toThrow('redis down');
    expect(updateConfigPresetImportRunning).not.toHaveBeenCalled();
    // Nothing new: the failure is not thrown again
    await expect(writer.flush()).resolves.toBeUndefined();
    await writer.set(1, result(1));
    expect(writtenBatches()).toEqual([['label-0'], ['label-1']]);
    expect(updateConfigPresetImportRunning).toHaveBeenCalledWith(user, STARTED_AT, 2);
  });

  it('writes what is left on close, and only logs a failure there', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, NEVER);
    await writer.set(0, result(0));
    await writer.set(1, result(1));
    vi.mocked(applyConfigPresetImportRunEvent).mockRejectedValueOnce(new Error('redis down'));
    await expect(writer.close()).resolves.toBeUndefined();
    expect(writtenBatches()).toEqual([['label-0', 'label-1']]);
    expect(warn).toHaveBeenCalledWith('[CONFIG PRESET] The last results of the import could not be written in the session', expect.anything());
    warn.mockRestore();
  });

  it('counts a position once, even when its result is replaced', async () => {
    const writer = createConfigPresetImportResultWriter(context, user, STARTED_AT, NEVER);
    await writer.set(3, result(3));
    await writer.set(3, result(3));
    expect(writer.count()).toBe(1);
    expect(writer.results.length).toBe(4);
  });
});
