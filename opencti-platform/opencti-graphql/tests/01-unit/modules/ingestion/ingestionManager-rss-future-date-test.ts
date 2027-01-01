import TurndownService from 'turndown';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BasicStoreEntityIngestionRss } from '../../../../src/modules/ingestion/ingestion-types';
import { logApp } from '../../../../src/config/conf';
import { redisPushIngestionLog } from '../../../../src/database/redis';
import { queueDetails } from '../../../../src/modules/connector/connector-domain';
import { findAllRssIngestion, patchRssIngestion } from '../../../../src/modules/ingestion/ingestion-rss-domain';
import { pushBundleToConnectorQueue, updateBuiltInConnectorInfo } from '../../../../src/manager/ingestionManager/ingestionManagerPushToQueue';
import { getHttpClient } from '../../../../src/utils/http-client';
import { rssExecutor } from '../../../../src/manager/ingestionManager';
import { testContext } from '../../../utils/testQuery';

vi.mock('../../../../src/database/redis', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/redis')>()),
  redisPushIngestionLog: vi.fn(),
}));
vi.mock('../../../../src/modules/connector/connector-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/connector/connector-domain')>()),
  queueDetails: vi.fn(),
}));
vi.mock('../../../../src/modules/ingestion/ingestion-rss-domain', () => ({
  findAllRssIngestion: vi.fn(),
  patchRssIngestion: vi.fn(),
}));
vi.mock('../../../../src/manager/ingestionManager/ingestionManagerPushToQueue', () => ({
  pushBundleToConnectorQueue: vi.fn(),
  updateBuiltInConnectorInfo: vi.fn(),
}));
vi.mock('../../../../src/utils/http-client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/utils/http-client')>()),
  getHttpClient: vi.fn(),
}));

const FIRST_RUN = '2026-01-10T12:00:00.000Z';
const SECOND_RUN = '2026-01-10T13:00:00.000Z';
const YESTERDAY_ITEM = { title: 'Yesterday', date: '2026-01-09T12:00:00.000Z' };
const FUTURE_ITEM = { title: 'Future', date: '2026-01-20T12:00:00.000Z' };
const NEW_ITEM = { title: 'New', date: '2026-01-10T12:30:00.000Z' };

describe('Ingestion manager: RSS items dated in the future', () => {
  let ingestion: BasicStoreEntityIngestionRss;

  const runAt = async (date: string, feedItems: { title: string; date: string }[]) => {
    vi.setSystemTime(new Date(date));
    vi.mocked(pushBundleToConnectorQueue).mockClear();
    const xml = `<rss version="2.0"><channel>${feedItems.map((i) => `<item><title>${i.title}</title><pubDate>${i.date}</pubDate></item>`).join('')}</channel></rss>`;
    vi.mocked(getHttpClient).mockReturnValue({ get: async () => ({ data: xml }) } as unknown as ReturnType<typeof getHttpClient>);
    await rssExecutor(testContext, new TurndownService());
    expect(ingestion.last_execution_status).toBe('success');
    return vi.mocked(pushBundleToConnectorQueue).mock.calls.flatMap(([, , bundle]) => bundle.objects as any[]);
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['Date'] });
    ingestion = {
      id: 'ingestion--rss',
      internal_id: 'ingestion--rss',
      name: 'My feed',
      uri: 'https://feed.example.com/rss',
      scheduling_period: 'auto',
      report_types: [],
    } as unknown as BasicStoreEntityIngestionRss;
    vi.mocked(redisPushIngestionLog).mockResolvedValue(undefined);
    vi.mocked(queueDetails).mockResolvedValue({ messages_number: 0, messages_size: 0 });
    vi.mocked(findAllRssIngestion).mockImplementation(async () => [{ ...ingestion }]);
    vi.mocked(patchRssIngestion).mockImplementation(async (_context, _user, _id, patch) => Object.assign(ingestion, patch) as any);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('should keep ingesting the feed after an item dated in the future', async () => {
    const warn = vi.spyOn(logApp, 'warn');

    const firstReports = await runAt(FIRST_RUN, [YESTERDAY_ITEM, FUTURE_ITEM]);
    expect(firstReports.map((r) => [r.name, r.published])).toEqual([['Yesterday', YESTERDAY_ITEM.date], ['Future', FIRST_RUN]]);
    expect(ingestion.current_state_date).toBe(YESTERDAY_ITEM.date);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('dated in the future'), { name: 'My feed', count: 1 });

    const secondReports = await runAt(SECOND_RUN, [YESTERDAY_ITEM, FUTURE_ITEM, NEW_ITEM]);
    expect(secondReports.map((r) => r.name)).toEqual(['New', 'Future']);
    expect(ingestion.current_state_date).toBe(NEW_ITEM.date);
    // Same id at each run, so the report of the future item is upserted and not created again
    expect(secondReports[1].id).toBe(firstReports[1].id);
  });

  it('should keep the previous state when all the new items are dated in the future', async () => {
    Object.assign(ingestion, { current_state_date: YESTERDAY_ITEM.date });
    const reports = await runAt(FIRST_RUN, [YESTERDAY_ITEM, FUTURE_ITEM]);
    expect(reports.map((r) => r.name)).toEqual(['Future']);
    expect(ingestion.current_state_date).toBe(YESTERDAY_ITEM.date);
  });

  it('should restart from the last execution when the stored state date is in the future', async () => {
    Object.assign(ingestion, { current_state_date: FUTURE_ITEM.date, last_execution_date: FIRST_RUN });
    const reports = await runAt(SECOND_RUN, [YESTERDAY_ITEM, NEW_ITEM]);
    expect(reports.map((r) => r.name)).toEqual(['New']);
    expect(ingestion.current_state_date).toBe(NEW_ITEM.date);
  });

  it('should repair a stored state date in the future even without any item to ingest', async () => {
    Object.assign(ingestion, { current_state_date: FUTURE_ITEM.date, last_execution_date: FIRST_RUN });
    expect(await runAt(SECOND_RUN, [YESTERDAY_ITEM])).toEqual([]);
    expect(ingestion.current_state_date).toBe(FIRST_RUN);
    expect(updateBuiltInConnectorInfo).toHaveBeenCalledWith(testContext, undefined, 'ingestion--rss', { state: { current_state_date: FIRST_RUN } });
  });

  it('should repair a stored state date in the future to now when the feed was never executed', async () => {
    Object.assign(ingestion, { current_state_date: FUTURE_ITEM.date });
    expect(await runAt(SECOND_RUN, [NEW_ITEM])).toEqual([]);
    expect(ingestion.current_state_date).toBe(SECOND_RUN);
  });
});
