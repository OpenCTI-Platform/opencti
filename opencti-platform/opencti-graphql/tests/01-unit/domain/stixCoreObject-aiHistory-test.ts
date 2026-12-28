import { beforeEach, describe, expect, it, vi } from 'vitest';
import { aiHistory } from '../../../src/domain/stixCoreObject';
import { queryAi } from '../../../src/database/ai-llm';
import { loadCreator } from '../../../src/database/members';
import { getHistory } from '../../../src/utils/ai/dataResolutionHelpers';

vi.mock('../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...await importOriginal<object>(),
  checkEnterpriseEdition: vi.fn(),
}));
vi.mock('../../../src/manager/telemetryManager', async (importOriginal) => ({
  ...await importOriginal<object>(),
  addAskAiQueryCount: vi.fn(),
}));
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({
  ...await importOriginal<object>(),
  storeLoadById: vi.fn().mockResolvedValue({ id: 'intrusion-set-id', entity_type: 'Intrusion-Set', name: 'APT test' }),
}));
vi.mock('../../../src/utils/ai/dataResolutionHelpers', async (importOriginal) => ({
  ...await importOriginal<object>(),
  getHistory: vi.fn().mockResolvedValue([{
    timestamp: '2026-01-01T00:00:00.000Z',
    event_type: 'mutation',
    event_scope: 'update',
    user_id: 'user-uuid',
    applicant_id: 'applicant-uuid',
    context_data: { id: 'intrusion-set-id', history_changes: [] },
  }]),
}));
vi.mock('../../../src/database/members', () => ({ loadCreator: vi.fn() }));
vi.mock('../../../src/database/ai-llm', () => ({ queryAi: vi.fn().mockResolvedValue('<h2>Summary</h2>') }));

const load = vi.fn().mockResolvedValue({ message: 'replaces `new` in `Description`' });
const context = { batch: { logContextDataBatchLoader: { load } } };
const viewer = { id: 'viewer-id' };
const sentPrompt = (call: number) => vi.mocked(queryAi).mock.calls[call][2] as string;

describe('aiHistory', () => {
  beforeEach(() => {
    vi.mocked(queryAi).mockClear();
    vi.mocked(loadCreator).mockReset();
    vi.mocked(loadCreator).mockResolvedValue({ name: 'John Doe' } as never);
  });

  it('gives the model the author name and the message, without any user id', async () => {
    await aiHistory(context, viewer, { id: 'intrusion-set-id', forceRefresh: true });

    // The applicant is the author when the action was made on behalf of someone
    expect(loadCreator).toHaveBeenCalledWith(context, viewer, 'applicant-uuid');
    expect(sentPrompt(0)).toContain('John Doe');
    expect(sentPrompt(0)).toContain('replaces `new` in `Description`');
    expect(sentPrompt(0)).not.toContain('user-uuid');
    expect(sentPrompt(0)).not.toContain('applicant-uuid');
  });

  it('gives the model the changes left out of the shortened message', async () => {
    load.mockResolvedValueOnce({
      message: 'replaces `new` in `Description` and 1 more operation',
      changes: [{ field: 'Confidence', changes_added: ['85'], changes_removed: ['20'] }],
    });

    await aiHistory(context, viewer, { id: 'intrusion-set-id', forceRefresh: true });

    expect(sentPrompt(0)).toContain('"field":"Confidence","changes_added":["85"],"changes_removed":["20"]');
  });

  it('resolves each author only once, however many activities they have', async () => {
    const log = (userId: string) => ({ timestamp: '2026-01-01T00:00:00.000Z', event_type: 'mutation', user_id: userId });
    vi.mocked(getHistory).mockResolvedValueOnce([log('first-author'), log('second-author'), log('first-author')] as never);

    await aiHistory(context, viewer, { id: 'intrusion-set-id', forceRefresh: true });

    expect(vi.mocked(loadCreator).mock.calls.map((call) => call[2])).toEqual(['first-author', 'second-author']);
  });

  it('computes the summary again once the cached one is too old', async () => {
    vi.useFakeTimers();
    try {
      const reader = { id: 'reader-id' };
      await aiHistory(context, reader, { id: 'intrusion-set-id' });
      await aiHistory(context, reader, { id: 'intrusion-set-id' });
      expect(queryAi).toHaveBeenCalledTimes(1);

      // Far beyond any configured refresh delay
      vi.advanceTimersByTime(365 * 24 * 60 * 60 * 1000);
      await aiHistory(context, reader, { id: 'intrusion-set-id' });
      expect(queryAi).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not serve a user the summary computed for another one', async () => {
    await aiHistory(context, viewer, { id: 'intrusion-set-id', forceRefresh: true });
    vi.mocked(loadCreator).mockResolvedValue({ name: 'Restricted' } as never);
    await aiHistory(context, { id: 'other-viewer-id' }, { id: 'intrusion-set-id' });

    expect(queryAi).toHaveBeenCalledTimes(2);
    expect(sentPrompt(1)).toContain('Restricted');
    expect(sentPrompt(1)).not.toContain('John Doe');
  });
});
