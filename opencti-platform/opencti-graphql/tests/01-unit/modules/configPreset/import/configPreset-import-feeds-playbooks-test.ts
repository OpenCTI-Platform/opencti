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

import { findAllRssIngestion } from '../../../../../src/modules/ingestion/ingestion-rss-domain';
import { findAllTaxiiIngestion } from '../../../../../src/modules/ingestion/ingestion-taxii-domain';
import { importConfigPresetFeed, isIngestionGroupMissing } from '../../../../../src/modules/ingestion/ingestion-import';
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

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(isIngestionGroupMissing).mockResolvedValue(false);
  vi.mocked(findAllRssIngestion).mockResolvedValue(rssFeeds as never);
  vi.mocked(findAllTaxiiIngestion).mockResolvedValue(taxiiFeeds as never);
  vi.mocked(importConfigPresetFeed).mockImplementation(async (_context, _user, _adapter, configuration) => ({
    status: 'created',
    exists: false,
    name: (configuration as { name: string }).name,
  }));
});

const feedOptions = (call: number) => vi.mocked(importConfigPresetFeed).mock.calls[call][4];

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
