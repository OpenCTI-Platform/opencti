import { beforeEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../src/config/conf';
import { getEntitiesListFromCache, getEntitiesMapFromCache, getEntityFromCache } from '../../../src/database/cache';
import { processBufferedEvents, processNotificationEvent } from '../../../src/manager/publisherManager';
import { NOTIFIER_CONNECTOR_WEBHOOK } from '../../../src/modules/notifier/notifier-statics';

vi.mock('../../../src/database/cache', () => ({
  getEntityFromCache: vi.fn(),
  getEntitiesListFromCache: vi.fn(),
  getEntitiesMapFromCache: vi.fn(),
}));

const NOTIFICATION_ID = 'notification-id';
const trigger = { internal_id: NOTIFICATION_ID, id: NOTIFICATION_ID, name: 'My trigger', trigger_type: 'live' };
const notificationMap = new Map([[NOTIFICATION_ID, trigger]] as any);

describe('Publisher manager notification failure details', () => {
  const notifier = {
    internal_id: 'webhook-notifier-id',
    name: 'My webhook',
    notifier_connector_id: NOTIFIER_CONNECTOR_WEBHOOK,
    notifier_configuration: JSON.stringify({ url: 'https://example.org/hook', verb: 'POST', template: '<% await 1 %>{}' }),
  };
  const recipient = { user_id: 'user-id', notifiers: [notifier.internal_id] } as any;
  const expectedMeta = {
    notifierId: 'webhook-notifier-id',
    notifierName: 'My webhook',
    notifierType: NOTIFIER_CONNECTOR_WEBHOOK,
    cause: expect.objectContaining({ message: expect.stringContaining('Invalid javascript') }),
  };

  beforeEach(() => {
    vi.clearAllMocks();
    (getEntityFromCache as any).mockResolvedValue({});
    (getEntitiesListFromCache as any).mockResolvedValue([notifier]);
    (getEntitiesMapFromCache as any).mockResolvedValue(new Map());
  });

  it('should name the notifier whose template is refused', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');

    await processNotificationEvent({} as any, notificationMap as any, NOTIFICATION_ID, recipient, [], new Map());

    await vi.waitFor(() => expect(logAppErrorSpy).toHaveBeenCalledTimes(1));
    expect(logAppErrorSpy).toHaveBeenCalledWith(expect.stringContaining('notification processing error'), expect.objectContaining(expectedMeta));
  });

  it('should name the notifier whose template is refused when notifications are buffered', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    const instance = { id: 'instance-id', entity_type: 'Report', name: 'My report' };
    (getEntitiesMapFromCache as any).mockResolvedValue(new Map([['user-id', { id: 'user-id', allowed_marking: [] }]]));

    const event = { notification_id: NOTIFICATION_ID, type: 'live', data: instance, targets: [{ user: recipient, type: 'create', message: 'a message' }] };
    await processBufferedEvents({} as any, notificationMap as any, [event] as any);

    await vi.waitFor(() => expect(logAppErrorSpy).toHaveBeenCalledTimes(1));
    expect(logAppErrorSpy).toHaveBeenCalledWith(expect.stringContaining('buffered notification processing error'), expect.objectContaining(expectedMeta));
  });

  it('should keep the id of a notifier that no longer exists', async () => {
    const logAppErrorSpy = vi.spyOn(logApp, 'error');
    (getEntitiesListFromCache as any).mockResolvedValue([]);
    const notificationData = [{ notification_id: NOTIFICATION_ID, instance: { id: 'instance-id', entity_type: 'Report' }, type: 'create', message: 'a message' }];

    await processNotificationEvent({} as any, notificationMap as any, NOTIFICATION_ID, recipient, notificationData as any, new Map());

    await vi.waitFor(() => expect(logAppErrorSpy).toHaveBeenCalledTimes(1));
    expect(logAppErrorSpy.mock.calls[0][1]).toMatchObject({ notifierId: 'webhook-notifier-id', notifierName: undefined });
  });
});
