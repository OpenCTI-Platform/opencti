import { afterEach, describe, it, vi, expect } from 'vitest';
import { FilterMode } from '../../../src/generated/graphql';
import { pirManagerHandler } from '../../../src/manager/pirManager';
import * as cache from '../../../src/database/cache';
import * as streamHandler from '../../../src/database/stream/stream-handler';
import * as pirDomain from '../../../src/modules/pir/pir-domain';

const originalGetEntitiesListFromCache = cache.getEntitiesListFromCache;

describe('pirManager: pirManagerHandler()', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const mockPirCache = (pirs: any[]) => {
    vi.spyOn(cache, 'getEntitiesListFromCache').mockImplementation(async (context, user, type) => {
      if (type === 'Pir') {
        return pirs;
      }
      return originalGetEntitiesListFromCache(context, user, type);
    });
  };

  const buildMockPir = (overrides: Partial<any> = {}) => ({
    id: 'pir-1',
    internal_id: 'pir-1',
    lastEventId: '1-0',
    pir_filters: JSON.stringify({ mode: FilterMode.And, filters: [], filterGroups: [] }),
    pir_criteria: [],
    ...overrides,
  });

  it('should update the Pir lastEventId when the stream advances', async () => {
    const mockPir = buildMockPir();
    mockPirCache([mockPir]);
    vi.spyOn(streamHandler, 'fetchStreamEventsRangeFromEventId').mockResolvedValue({ lastEventId: '2-0' } as any);
    const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as any);

    await pirManagerHandler();

    expect(updatePirSpy).toHaveBeenCalledTimes(1);
    expect(updatePirSpy).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      mockPir.id,
      [{ key: 'lastEventId', value: ['2-0'] }],
      { auditLogEnabled: false },
    );
  });

  it('should not update the Pir lastEventId when the stream does not advance', async () => {
    const mockPir = buildMockPir();
    mockPirCache([mockPir]);
    vi.spyOn(streamHandler, 'fetchStreamEventsRangeFromEventId').mockResolvedValue({ lastEventId: mockPir.lastEventId } as any);
    const updatePirSpy = vi.spyOn(pirDomain, 'updatePir').mockResolvedValue({} as any);

    await pirManagerHandler();

    expect(updatePirSpy).not.toHaveBeenCalled();
  });
});
