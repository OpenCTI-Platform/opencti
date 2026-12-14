import { beforeEach, describe, expect, it, vi } from 'vitest';

const lists = new Map<string, string[]>();
const hashes = new Map<string, Record<string, string>>();
const lrange = (key: string, start: number, stop: number) => {
  const list = lists.get(key) ?? [];
  const from = start < 0 ? Math.max(list.length + start, 0) : start;
  const to = stop < 0 ? list.length + stop : stop;
  return list.slice(from, to + 1);
};
const commands = {
  llen: (key: string) => (lists.get(key) ?? []).length,
  hgetall: (key: string) => hashes.get(key) ?? {},
  lrange,
};
const multi = () => {
  const queued: (() => unknown)[] = [];
  const tx = {
    llen: (key: string) => (queued.push(() => commands.llen(key)), tx),
    hgetall: (key: string) => (queued.push(() => commands.hgetall(key)), tx),
    lrange: (key: string, start: number, stop: number) => (queued.push(() => commands.lrange(key, start, stop)), tx),
    exec: async () => queued.map((command) => [null, command()]),
  };
  return tx;
};
const client = { multi, lrange: vi.fn(async (key: string, start: number, stop: number) => lrange(key, start, stop)) };

vi.mock('../../../../../src/database/redis', () => ({
  CONFIG_PRESET_IMPORT_SESSION_TTL: 60,
  getClientBase: () => client,
}));

import { CONFIG_PRESET_IMPORT_LEGACY_PROBLEMS_LIMIT, redisReadConfigPresetImportProgress } from '../../../../../src/modules/configPreset/import/configPreset-import-redis';

const USER = 'user-id';
const STARTED_AT = '2026-12-11T10:00:00.000Z';
const key = (name: string) => `config_preset_import_{${USER}_${STARTED_AT}}_${name}`;
const failed = (i: number) => JSON.stringify({ type: 'labels', key: `label-${i}`, status: 'FAILED', reason: 'boom' });

describe('Config preset import: the progress of a session stored by the previous version', () => {
  beforeEach(() => {
    lists.clear();
    hashes.clear();
    client.lrange.mockClear();
  });

  it('should read the legacy problems on every read, at most 100', async () => {
    const legacy = Array.from({ length: 150 }, (_, i) => failed(i));
    lists.set(key('results'), legacy);
    lists.set(key('problems'), legacy);
    hashes.set(key('counts'), { 'labels|failed': '150' });

    const first = await redisReadConfigPresetImportProgress(USER, STARTED_AT, 20, 10);
    const second = await redisReadConfigPresetImportProgress(USER, STARTED_AT, 20, 10);

    expect(first.problems).toHaveLength(CONFIG_PRESET_IMPORT_LEGACY_PROBLEMS_LIMIT);
    expect(first.problems[0]).toMatchObject({ key: 'label-0' });
    expect(second.problems).toEqual(first.problems);
    expect(lists.get(key('problems'))).toHaveLength(150);
  });

  it('should not read the legacy list for a run without problems', async () => {
    lists.set(key('results'), [JSON.stringify({ type: 'labels', key: 'label-0', status: 'CREATED', reason: null })]);
    hashes.set(key('counts'), { 'labels|created': '1' });

    const progress = await redisReadConfigPresetImportProgress(USER, STARTED_AT, 20, 10);

    expect(progress.problems).toEqual([]);
    expect(client.lrange).not.toHaveBeenCalled();
  });

  it('should read the per-type problems of a new run, not the legacy list', async () => {
    lists.set(key('results'), [failed(0)]);
    lists.set(key('problems_labels'), [failed(0)]);
    hashes.set(key('counts'), { 'labels|failed': '1' });

    const progress = await redisReadConfigPresetImportProgress(USER, STARTED_AT, 20, 10);

    expect(progress.problems).toEqual([JSON.parse(failed(0))]);
    expect(client.lrange).not.toHaveBeenCalled();
  });
});
