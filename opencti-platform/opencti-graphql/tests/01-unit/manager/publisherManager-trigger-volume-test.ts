import { describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../src/config/conf';
import { getEntitiesListFromCache, getEntityFromCache } from '../../../src/database/cache';
import { processNotificationEvent } from '../../../src/manager/publisherManager';
import { addNotification } from '../../../src/modules/notification/notification-domain';
import { NOTIFIER_CONNECTOR_UI } from '../../../src/modules/notifier/notifier-statics';

vi.mock('../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(),
  getEntitiesListFromCache: vi.fn(),
  getEntitiesMapFromCache: vi.fn(),
}));

vi.mock('../../../src/modules/notification/notification-domain', () => ({
  addNotification: vi.fn(),
}));

vi.mock('../../../src/manager/telemetryManager', () => ({
  addNotificationSentCount: vi.fn(),
}));

describe('Publisher manager trigger volume', () => {
  it('names the trigger whose notifications pass the threshold', async () => {
    vi.mocked(getEntityFromCache).mockResolvedValue({} as never);
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([{ internal_id: 'ui', notifier_connector_id: NOTIFIER_CONNECTOR_UI }] as never);
    vi.mocked(addNotification).mockResolvedValue(undefined as never);
    const warn = vi.spyOn(logApp, 'warn');
    const notificationMap = new Map([['trigger-id', { internal_id: 'trigger-id', id: 'trigger-id', name: 'My trigger', trigger_type: 'live' }]]);
    const user = { user_id: 'user-id', notifiers: ['ui'] };

    for (let index = 0; index < 1001; index += 1) {
      await processNotificationEvent({} as never, notificationMap as never, 'trigger-id', user as never, [], new Map());
    }

    expect(warn).toHaveBeenCalledExactlyOnceWith(
      '[OPENCTI-MODULE] Publisher manager trigger is sending an unusual number of notifications',
      { manager: 'PUBLISHER_MANAGER', triggerId: 'trigger-id', trigger_name: 'My trigger', notifications_count: 1001 },
    );
  });
});
