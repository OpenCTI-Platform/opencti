import type { BasicStoreEntityNotifier } from '../../../../src/modules/notifier/notifier-types';
import { NOTIFIER_CONNECTOR_EMAIL, NOTIFIER_CONNECTOR_WEBHOOK } from '../../../../src/modules/notifier/notifier-statics';

export const WEBHOOK_URL = 'https://hooks.slack.com/services/T000/B000/secret-token-in-path';
export const WEBHOOK_AUTHORIZATION = 'Bearer header-secret-value';
export const WEBHOOK_TOKEN = 'param-secret-value';

export const emailNotifier = {
  id: 'email-notifier-id',
  internal_id: 'email-notifier-id',
  standard_id: 'notifier--3f1e2d4c-5b6a-4978-8c9d-0e1f2a3b4c5d',
  entity_type: 'Notifier',
  creator_id: ['creator-secret-id'],
  created_at: '2026-01-01T00:00:00.000Z',
  name: 'Email to SOC',
  description: 'Mails the SOC',
  notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL,
  notifier_configuration: JSON.stringify({ title: 'Alert', template: '<p>Hello</p>' }),
  restricted_members: [],
} as unknown as BasicStoreEntityNotifier;

export const webhookNotifier = {
  ...emailNotifier,
  id: 'webhook-notifier-id',
  internal_id: 'webhook-notifier-id',
  standard_id: 'notifier--8a7b6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c5d',
  name: 'Slack webhook',
  description: null,
  notifier_connector_id: NOTIFIER_CONNECTOR_WEBHOOK,
  notifier_configuration: JSON.stringify({
    verb: 'POST',
    url: WEBHOOK_URL,
    template: '{"text":"hello"}',
    headers: [{ attribute: 'Authorization', value: WEBHOOK_AUTHORIZATION }, { attribute: 'Content-Type', value: 'application/json' }],
    params: [{ attribute: 'token', value: WEBHOOK_TOKEN }],
  }),
  restricted_members: [{ id: 'group-internal-id', access_right: 'admin' }, { id: 'user-internal-id', access_right: 'admin' }, { id: 'ALL', access_right: 'view' }],
} as unknown as BasicStoreEntityNotifier;

export const ALL_NOTIFIERS = [emailNotifier, webhookNotifier];
