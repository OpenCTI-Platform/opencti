import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));

import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import { exportNotifier } from '../../../../src/modules/notifier/notifier-export';
import { emailNotifier, WEBHOOK_URL, webhookNotifier } from '../configPreset/configPreset-notifiers-fixtures';
import { ENTITY_TYPE_GROUP } from '../../../../src/schema/internalObject';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_CREATOR } from '../../../../src/utils/access';
import type { BasicStoreEntityNotifier } from '../../../../src/modules/notifier/notifier-types';
import type { AuthContext } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const entities = {
  'group-internal-id': { internal_id: 'group-internal-id', standard_id: 'group--std', entity_type: ENTITY_TYPE_GROUP },
  'user-internal-id': { internal_id: 'user-internal-id', standard_id: 'user--std', entity_type: ENTITY_TYPE_USER },
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(internalFindByIdsMapped).mockImplementation(async (_c, _u, ids) => (
    Object.fromEntries((ids as string[]).filter((id) => id in entities).map((id) => [id, entities[id as keyof typeof entities]])) as never
  ));
});

describe('exportNotifier', () => {
  it('exports an email notifier with its configuration object', async () => {
    expect(await exportNotifier(context, emailNotifier)).toEqual({
      name: 'Email to SOC',
      description: 'Mails the SOC',
      notifier_connector_id: emailNotifier.notifier_connector_id,
      notifier_configuration: { title: 'Alert', template: '<p>Hello</p>' },
      authorized_members: [],
    });
    expect(internalFindByIdsMapped).not.toHaveBeenCalled();
  });

  it('exports a webhook without its url nor its secrets, with the groups and the whole platform and without the users', async () => {
    const exported = await exportNotifier(context, webhookNotifier);
    expect(exported.description).toBe('');
    expect(exported.notifier_configuration).toEqual({
      verb: 'POST',
      template: '{"text":"hello"}',
      headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'Content-Type', value: 'application/json' }],
      params: [{ attribute: 'token', value: '' }],
    });
    expect(exported.authorized_members).toEqual([{ id: 'group--std', access_right: 'admin' }, { id: MEMBER_ACCESS_ALL, access_right: 'view' }]);
    expect(JSON.stringify(exported)).not.toContain(WEBHOOK_URL);
  });

  it('exports a notifier without members', async () => {
    const exported = await exportNotifier(context, { ...emailNotifier, restricted_members: undefined } as unknown as BasicStoreEntityNotifier);
    expect(exported.authorized_members).toEqual([]);
  });

  it('exports a notifier shared with users only as restricted to the importing user, never as open to everyone', async () => {
    const usersOnly = { ...emailNotifier, restricted_members: [{ id: 'user-internal-id', access_right: 'view' }] } as unknown as BasicStoreEntityNotifier;
    expect((await exportNotifier(context, usersOnly)).authorized_members).toEqual([{ id: MEMBER_ACCESS_CREATOR, access_right: 'view' }]);
  });

  it.each(['{not json', '[]', 'null', undefined])('throws on a configuration that is not a JSON object: %s', async (configuration) => {
    await expect(exportNotifier(context, { ...emailNotifier, notifier_configuration: configuration } as unknown as BasicStoreEntityNotifier))
      .rejects.toThrow('Notifier has an invalid configuration');
  });
});
