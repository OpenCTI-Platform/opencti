import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { getLiveActivityNotifications } from '../../../src/manager/activityManager';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { SETTINGS_SECURITYACTIVITY } from '../../../src/utils/access';
import { addTrigger, addTriggerActivity } from '../../../src/modules/notification/notification-domain';
import { type BasicStoreEntityTrigger, ENTITY_TYPE_TRIGGER } from '../../../src/modules/notification/notification-types';
import { TriggerEventType, TriggerType } from '../../../src/generated/graphql';
import { deleteElementById, patchAttribute } from '../../../src/database/middleware';
import { resetCacheForEntity } from '../../../src/database/cache';

describe('Activity manager - getLiveActivityNotifications with a trigger converted from a knowledge trigger', () => {
  let convertedTriggerId: string;
  let activityTriggerId: string;

  beforeAll(async () => {
    const knowledgeTrigger = await addTrigger(testContext, ADMIN_USER, {
      name: 'knowledge trigger converted to activity',
      event_types: [TriggerEventType.Create],
      notifiers: [],
      instance_trigger: false,
    }, TriggerType.Live);
    convertedTriggerId = knowledgeTrigger.id;
    // Same state as a knowledge trigger whose scope was patched before the trigger edition allow-list
    await patchAttribute(testContext, ADMIN_USER, convertedTriggerId, ENTITY_TYPE_TRIGGER, { trigger_scope: 'activity' });
    const activityTrigger = await addTriggerActivity(testContext, ADMIN_USER, {
      name: 'activity trigger',
      notifiers: [],
      recipients: [ADMIN_USER.id],
    }, TriggerType.Live);
    activityTriggerId = activityTrigger.id;
    resetCacheForEntity(ENTITY_TYPE_TRIGGER);
  });

  afterAll(async () => {
    await deleteElementById(testContext, ADMIN_USER, convertedTriggerId, ENTITY_TYPE_TRIGGER);
    await deleteElementById(testContext, ADMIN_USER, activityTriggerId, ENTITY_TYPE_TRIGGER);
    resetCacheForEntity(ENTITY_TYPE_TRIGGER);
  });

  it('should not select an activity trigger without the SETTINGS_SECURITYACTIVITY authority', async () => {
    const converted = await storeLoadById<BasicStoreEntityTrigger>(testContext, ADMIN_USER, convertedTriggerId, ENTITY_TYPE_TRIGGER);
    expect(converted.trigger_scope).toBe('activity');
    expect(converted.authorized_authorities).not.toContain(SETTINGS_SECURITYACTIVITY);
    const notifications = await getLiveActivityNotifications(testContext);
    const triggerIds = notifications.map((notif) => notif.trigger.internal_id);
    expect(triggerIds).toContain(activityTriggerId);
    expect(triggerIds).not.toContain(convertedTriggerId);
  });
});
