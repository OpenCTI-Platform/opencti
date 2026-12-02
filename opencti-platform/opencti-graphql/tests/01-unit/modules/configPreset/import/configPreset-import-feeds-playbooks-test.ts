import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/ingestion/ingestion-rss-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/ingestion/ingestion-rss-domain')>()),
  findAllRssIngestion: vi.fn(),
}));
vi.mock('../../../../../src/modules/ingestion/ingestion-taxii-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/ingestion/ingestion-taxii-domain')>()),
  findAllTaxiiIngestion: vi.fn(),
}));
vi.mock('../../../../../src/modules/ingestion/ingestion-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/ingestion/ingestion-import')>()),
  importConfigPresetFeed: vi.fn(),
  isIngestionGroupMissing: vi.fn(async () => false),
}));
vi.mock('../../../../../src/modules/playbook/playbook-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/playbook/playbook-import')>()),
  findPlaybooks: vi.fn(),
  importConfigPresetPlaybook: vi.fn(),
}));

import { findAllRssIngestion } from '../../../../../src/modules/ingestion/ingestion-rss-domain';
import { findAllTaxiiIngestion } from '../../../../../src/modules/ingestion/ingestion-taxii-domain';
import { importConfigPresetFeed, isIngestionGroupMissing } from '../../../../../src/modules/ingestion/ingestion-import';
import { findPlaybooks, importConfigPresetPlaybook } from '../../../../../src/modules/playbook/playbook-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { computeConfigPresetItems } from '../../../../../src/modules/configPreset/import/configPreset-import-domain';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = (id: string) => CONFIG_PRESET_FAMILIES.find((candidate) => candidate.id === id)!;
const item = (type: string, name: string): ConfigPresetBundleItem => ({ type, id: name, path: `${type}/${name}.json`, configuration: { name } });
const computed = {} as ConfigPresetComputedItem;

const rssFeeds = [{ id: 'rss-1', name: 'News' }, { id: 'rss-2', name: 'Blog' }];
const taxiiFeeds = [{ id: 'taxii-1', name: 'Partner' }];
const playbooks = [{ id: 'playbook-1', name: 'Enrich' }];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(isIngestionGroupMissing).mockResolvedValue(false);
  vi.mocked(findAllRssIngestion).mockResolvedValue(rssFeeds as never);
  vi.mocked(findAllTaxiiIngestion).mockResolvedValue(taxiiFeeds as never);
  vi.mocked(findPlaybooks).mockResolvedValue(playbooks as never);
  vi.mocked(importConfigPresetFeed).mockImplementation(async (_context, _user, _adapter, configuration) => ({
    status: 'created',
    exists: false,
    name: (configuration as { name: string }).name,
  }));
  vi.mocked(importConfigPresetPlaybook).mockImplementation(async (_context, _user, configuration) => ({
    status: 'created',
    exists: false,
    name: (configuration as { name: string }).name,
  }));
});

const feedOptions = (call: number) => vi.mocked(importConfigPresetFeed).mock.calls[call][4];
const playbookOptions = (call: number) => vi.mocked(importConfigPresetPlaybook).mock.calls[call][3];

describe('Feeds import (registry): the feeds of the platform read once', () => {
  it('reads the feeds of each type once for all the items of a preview, and gives each item the ones of its type', async () => {
    const items = [item('rssFeeds', 'A'), item('taxiiFeeds', 'B'), item('rssFeeds', 'C'), item('rssFeeds', 'D')];
    await computeConfigPresetItems(context, user, items, { availability: new Map([['rssFeeds', true], ['taxiiFeeds', true]]) });
    expect(findAllRssIngestion).toHaveBeenCalledTimes(1);
    expect(findAllTaxiiIngestion).toHaveBeenCalledTimes(1);
    expect(importConfigPresetFeed).toHaveBeenCalledTimes(4);
    expect(feedOptions(0).existingFeeds).toEqual(rssFeeds);
    expect(feedOptions(1).existingFeeds).toEqual(taxiiFeeds);
    // The same list for every item of the type: what one item creates, the next ones see
    expect(feedOptions(2).existingFeeds).toBe(feedOptions(0).existingFeeds);
    expect(feedOptions(3).existingFeeds).toBe(feedOptions(0).existingFeeds);
  });

  it('gives the feeds read ahead to the write too', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('rssFeeds').importer!.prepare!(context, user, [item('rssFeeds', 'A')], plan);
    await family('rssFeeds').importer!.apply(context, user, item('rssFeeds', 'A'), computed, ConfigImportMode.Copy, plan);
    expect(feedOptions(0)).toMatchObject({ mode: ConfigImportMode.Copy, existingFeeds: rssFeeds });
  });

  it('drops the feeds read ahead when a write fails, which can leave the feed stored: the next items read the feeds', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('rssFeeds').importer!.prepare!(context, user, [item('rssFeeds', 'A'), item('taxiiFeeds', 'B')], plan);
    await family('taxiiFeeds').importer!.prepare!(context, user, [item('taxiiFeeds', 'B')], plan);
    vi.mocked(importConfigPresetFeed).mockRejectedValueOnce(new Error('queue registration failed'));
    await expect(family('rssFeeds').importer!.apply(context, user, item('rssFeeds', 'A'), computed, ConfigImportMode.Copy, plan)).rejects.toThrow('queue registration failed');
    expect(plan.existingFeeds?.get('rssFeeds')).toBeUndefined();
    // The feeds of another type are not touched
    expect(plan.existingFeeds?.get('taxiiFeeds')).toEqual(taxiiFeeds);
    await family('rssFeeds').importer!.compute(context, user, item('rssFeeds', 'C'), plan, ConfigImportMode.Copy);
    expect(feedOptions(1).existingFeeds).toBeUndefined();
  });

  it('keeps no feed read ahead when the read fails, not even the ones of an earlier read: each item reads them', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('rssFeeds').importer!.prepare!(context, user, [item('rssFeeds', 'A')], plan);
    vi.mocked(findAllRssIngestion).mockRejectedValueOnce(new Error('search timeout'));
    await expect(family('rssFeeds').importer!.prepare!(context, user, [item('rssFeeds', 'A')], plan)).rejects.toThrow('search timeout');
    expect(plan.existingFeeds?.get('rssFeeds')).toBeUndefined();
    await family('rssFeeds').importer!.compute(context, user, item('rssFeeds', 'A'), plan, ConfigImportMode.Overwrite);
    expect(feedOptions(0).existingFeeds).toBeUndefined();
  });
});

describe('Playbooks import (registry): the playbooks of the platform read once', () => {
  it('reads the playbooks once for all the items of a preview, and gives them to each item', async () => {
    const items = [item('playbooks', 'A'), item('playbooks', 'B'), item('playbooks', 'C')];
    await computeConfigPresetItems(context, user, items, { availability: new Map([['playbooks', true]]) });
    expect(findPlaybooks).toHaveBeenCalledTimes(1);
    expect(importConfigPresetPlaybook).toHaveBeenCalledTimes(3);
    expect(playbookOptions(0).existingPlaybooks).toEqual(playbooks);
    expect(playbookOptions(1).existingPlaybooks).toBe(playbookOptions(0).existingPlaybooks);
    expect(playbookOptions(2).existingPlaybooks).toBe(playbookOptions(0).existingPlaybooks);
  });

  it('gives the playbooks read ahead to the write too', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('playbooks').importer!.prepare!(context, user, [item('playbooks', 'A')], plan);
    await family('playbooks').importer!.apply(context, user, item('playbooks', 'A'), computed, ConfigImportMode.Copy, plan);
    expect(playbookOptions(0)).toMatchObject({ mode: ConfigImportMode.Copy, existingPlaybooks: playbooks });
  });

  it('drops the playbooks read ahead when a write fails, which can leave the playbook stored: the next items read the playbooks', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('playbooks').importer!.prepare!(context, user, [item('playbooks', 'A')], plan);
    vi.mocked(importConfigPresetPlaybook).mockRejectedValueOnce(new Error('queue registration failed'));
    await expect(family('playbooks').importer!.apply(context, user, item('playbooks', 'A'), computed, ConfigImportMode.Copy, plan)).rejects.toThrow('queue registration failed');
    expect(plan.existingPlaybooks).toBeUndefined();
    await family('playbooks').importer!.compute(context, user, item('playbooks', 'B'), plan, ConfigImportMode.Copy);
    expect(playbookOptions(1).existingPlaybooks).toBeUndefined();
  });

  it('keeps no playbook read ahead when the read fails, not even the ones of an earlier read: each item reads them', async () => {
    const plan: ConfigPresetImportPlan = { created: new Set() };
    await family('playbooks').importer!.prepare!(context, user, [item('playbooks', 'A')], plan);
    vi.mocked(findPlaybooks).mockRejectedValueOnce(new Error('search timeout'));
    await expect(family('playbooks').importer!.prepare!(context, user, [item('playbooks', 'A')], plan)).rejects.toThrow('search timeout');
    expect(plan.existingPlaybooks).toBeUndefined();
    await family('playbooks').importer!.compute(context, user, item('playbooks', 'A'), plan, ConfigImportMode.Overwrite);
    expect(playbookOptions(0).existingPlaybooks).toBeUndefined();
  });
});
