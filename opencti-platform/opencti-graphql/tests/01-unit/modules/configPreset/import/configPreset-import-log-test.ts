import { afterEach, describe, expect, it, vi } from 'vitest';
import { logApp, prepareLogMetadata } from '../../../../../src/config/conf';
import { computeConfigPresetItems } from '../../../../../src/modules/configPreset/import/configPreset-import-domain';
import {
  describeConfigPresetItemShape,
  endConfigPresetImportLog,
  logConfigPresetImportFailure,
  recordConfigPresetImportItem,
  startConfigPresetImportLog,
} from '../../../../../src/modules/configPreset/import/configPreset-import-log';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundleItem } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';

const FILE = 'config_preset/import/id/bundle.zip';
const user = { id: 'user-id' } as AuthUser;
const labels = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'labels')!.importer!;
const created = { label: 'label', translatable: false, exists: false, conflict: false, status: 'created' as const };

const labelItems = (count: number): ConfigPresetBundleItem[] => Array.from({ length: count }, (_, i) => ({
  type: 'labels',
  id: `label--${i}`,
  path: `taxonomy/labels/label--${i}.json`,
  configuration: { value: `secret-value-${i}`, color: '#ff0000', aliases: [] },
}));

describe('Config preset import: the logs of the preview and the dry run', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('names the item an importer throws on, where it stands and its shape, never its values', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    const failure = new TypeError("Cannot read properties of null (reading 'map')");
    vi.spyOn(labels, 'compute').mockImplementation(async (_context, _user, item) => {
      if (item.id === 'label--2') {
        throw failure;
      }
      return created;
    });
    const context = { source: 'test' } as AuthContext;
    const log = startConfigPresetImportLog(context, user, 'preview', FILE);
    await expect(computeConfigPresetItems(context, user, labelItems(5), { log })).rejects.toBe(failure);
    expect(warn).toHaveBeenCalledTimes(1);
    const [message, meta] = warn.mock.calls[0] as [string, Record<string, unknown>];
    expect(message).toBe('[CONFIG PRESET] An item of the bundle could not be computed');
    expect(meta).toMatchObject({
      source: 'preview',
      file_id: FILE,
      item_type: 'labels',
      item_id: 'label--2',
      item_path: 'taxonomy/labels/label--2.json',
      position: '3/5',
      item_shape: '{ aliases: array(0), color: string, value: string }',
      cause: failure,
    });
    // How long the computation and the failing item ran before the failure
    expect(meta).toMatchObject({ prepare_ms: expect.any(Number), compute_ms: expect.any(Number), item_ms: expect.any(Number) });
    // What was computed before the failure: the time per type up to it
    expect(meta).not.toHaveProperty('cancelled');
    expect(meta.types).toEqual([expect.stringMatching(/^labels: 2 items, 0 existing, /)]);
    expect(JSON.stringify(meta)).not.toContain('secret-value');
  });

  it('says the request was cut when its signal is aborted, whatever error the running call ends with', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    const controller = new AbortController();
    vi.spyOn(labels, 'compute').mockImplementation(async (_context, _user, item) => {
      if (item.id === 'label--1') {
        // The proxy closes the request while the database answers: the search fails as a read error
        controller.abort();
        throw new Error('Find direct ids fail');
      }
      return created;
    });
    const context = { source: 'test', requestAbortSignal: controller.signal } as AuthContext;
    const log = startConfigPresetImportLog(context, user, 'preview', FILE);
    await expect(computeConfigPresetItems(context, user, labelItems(3), { log })).rejects.toThrow('Find direct ids fail');
    expect(warn.mock.calls[0][1]).toMatchObject({ cancelled: true, item_id: 'label--1', position: '2/3' });
  });

  it('names no item when the request is cut between two items: the next one never started', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    const controller = new AbortController();
    vi.spyOn(labels, 'compute').mockImplementation(async (_context, _user, item) => {
      if (item.id === 'label--1') {
        // The proxy closes the request once this item is computed
        controller.abort();
      }
      return created;
    });
    const context = { source: 'test', requestAbortSignal: controller.signal } as AuthContext;
    const log = startConfigPresetImportLog(context, user, 'preview', FILE);
    await expect(computeConfigPresetItems(context, user, labelItems(3), { log })).rejects.toThrow();
    expect(warn).toHaveBeenCalledTimes(1);
    const [message, meta] = warn.mock.calls[0] as [string, Record<string, unknown>];
    expect(message).toBe('[CONFIG PRESET] The request was cut between two items of the bundle');
    expect(meta).toMatchObject({ cancelled: true, computed_items: '2/3', compute_ms: expect.any(Number) });
    expect(meta).not.toHaveProperty('item_id');
  });

  it('names the family whose read ahead fails', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockRejectedValue(new Error('search timeout'));
    const context = { source: 'test' } as AuthContext;
    const log = startConfigPresetImportLog(context, user, 'dry_run', FILE);
    await expect(computeConfigPresetItems(context, user, labelItems(3), { log })).rejects.toThrow('search timeout');
    expect(warn.mock.calls[0][0]).toBe('[CONFIG PRESET] The items of a family could not be read ahead');
    expect(warn.mock.calls[0][1]).toMatchObject({ source: 'dry_run', family: 'labels', family_items: 3, family_ms: expect.any(Number) });
  });

  it('logs nothing for a computation that is not a preview or a dry run', async () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockRejectedValue(new Error('boom'));
    await expect(computeConfigPresetItems({ source: 'test' } as AuthContext, user, labelItems(1))).rejects.toThrow('boom');
    expect(warn).not.toHaveBeenCalled();
  });

  it('tells, once the items are computed, the time of each step and per type, and how many items exist already', async () => {
    const info = vi.spyOn(logApp, 'info').mockImplementation(() => {});
    vi.spyOn(labels, 'prepare').mockResolvedValue(undefined);
    vi.spyOn(labels, 'compute').mockImplementation(async (_context, _user, item) => ({ ...created, exists: item.id !== 'label--0' }));
    const context = { source: 'test' } as AuthContext;
    const log = startConfigPresetImportLog(context, user, 'preview', FILE);
    await computeConfigPresetItems(context, user, labelItems(4), { log });
    endConfigPresetImportLog(log);
    const [message, meta] = info.mock.calls[0] as [string, Record<string, unknown>];
    expect(message).toBe('[CONFIG PRESET] Bundle items computed');
    expect(meta).toMatchObject({ source: 'preview', duration_ms: expect.any(Number), prepare_ms: expect.any(Number), compute_ms: expect.any(Number) });
    expect(meta.types).toEqual([expect.stringMatching(/^labels: 4 items, 3 existing, \d+ ms, avg [\d.]+ ms, max \d+ ms \(label--\d\)$/)]);
  });

  it('keeps a quick dry run out of the info logs: it is sent after each change of the selection', async () => {
    const info = vi.spyOn(logApp, 'info').mockImplementation(() => {});
    const debug = vi.spyOn(logApp, 'debug').mockImplementation(() => {});
    endConfigPresetImportLog(startConfigPresetImportLog({ source: 'test' } as AuthContext, user, 'dry_run', FILE));
    expect(info).not.toHaveBeenCalled();
    expect(debug.mock.calls[0][0]).toBe('[CONFIG PRESET] Bundle items computed');
  });
});

describe('Config preset import: the logs as the logger writes them', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('keeps where a failure happened and the zeros of each type, whatever the number of types', () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const log = startConfigPresetImportLog({ source: 'test' } as AuthContext, user, 'preview', FILE);
    // More types than the 100 keys the logger keeps would allow as objects
    for (let i = 0; i < 30; i += 1) {
      recordConfigPresetImportItem(log, { type: `type${i}`, id: `item--${i}`, path: `p/${i}.json`, configuration: {} }, 2, false);
    }
    const failure = new Error('boom');
    logConfigPresetImportFailure(log, { source: 'test' } as AuthContext, 'An item of the bundle could not be computed', failure, {
      item_type: 'type29',
      item_id: 'item--29',
      position: '30/30',
    });
    const written = prepareLogMetadata(warn.mock.calls[0][1]) as Record<string, unknown> & { types: string[]; cause: { message: string } };
    expect(written).toMatchObject({ item_type: 'type29', item_id: 'item--29', position: '30/30', file_id: FILE });
    expect(written.cause.message).toBe('boom');
    expect(written.types).toHaveLength(30);
    expect(written.types[0]).toMatch(/^type0: 1 items, 0 existing, 2 ms/);
  });
});

describe('Config preset import: the shape of an item', () => {
  it('gives the keys and the type of each value, never a value', () => {
    expect(describeConfigPresetItemShape({ name: 'feed', uri: 'https://user:token@host', author: null, markings: [{ id: 'a' }, { id: 'b' }], enabled: true }))
      .toBe('{ author: null, enabled: boolean, markings: array(2) of { id: string }, name: string, uri: string }');
  });

  it('stops two levels down and says when an array mixes types', () => {
    expect(describeConfigPresetItemShape({ a: { b: { c: 1 } }, list: [1, 'x', null] })).toBe('{ a: { b: object }, list: array(3) of mixed(number | string | null) }');
  });

  it('keeps a bounded line for an object with many keys', () => {
    const shape = describeConfigPresetItemShape(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, i])));
    expect(shape).toContain('…10 more');
  });
});
