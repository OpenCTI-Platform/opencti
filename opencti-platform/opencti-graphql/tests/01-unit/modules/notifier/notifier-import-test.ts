import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/modules/notifier/notifier-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/notifier/notifier-domain')>()),
  addNotifier: vi.fn(),
  notifierEdit: vi.fn(),
  findNotifiersByName: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));

import '../../../../src/modules/notifier/notifier';
import { ENTITY_TYPE_NOTIFIER } from '../../../../src/modules/notifier/notifier-types';
import { schemaAttributesDefinition } from '../../../../src/schema/schema-attributes';
import { addNotifier, findNotifiersByName, notifierEdit } from '../../../../src/modules/notifier/notifier-domain';
import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import { importNotifier, NOTIFIER_RESTRICTED_TO_IMPORTER_REASON } from '../../../../src/modules/notifier/notifier-import';
import { NOTIFIER_DESTINATION_CHANGED_REASON } from '../../../../src/modules/notifier/notifier-credentials';
import { NOTIFIER_CONNECTOR_EMAIL, NOTIFIER_CONNECTOR_WEBHOOK } from '../../../../src/modules/notifier/notifier-statics';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { ENTITY_TYPE_GROUP } from '../../../../src/schema/internalObject';
import { ENTITY_TYPE_USER } from '../../../../src/modules/user/user-types';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_CREATOR, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_VIEW } from '../../../../src/utils/access';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test', draft_context: 'draft-id' } as AuthContext;
const liveContext = { ...context, draft_context: '' };
const user = { id: 'user-id' } as AuthUser;
const GROUP_STANDARD = 'group--11111111-1111-4111-8111-111111111111';
const GROUP_INTERNAL = '22222222-2222-4222-8222-222222222222';
const MISSING_GROUP = 'group--99999999-9999-4999-8999-999999999999';
const USER_INTERNAL = '55555555-5555-4555-8555-555555555555';
const emailConfiguration = { title: 'Alert', template: 'Hello' };
const bundleWebhook = {
  verb: 'POST',
  template: 'hello',
  headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'Content-Type', value: 'application/json' }],
  params: [{ attribute: 'token', value: '' }],
};
const URL_VALUE = 'https://hooks.example.com/services/abc';
const configuration = (overrides: Record<string, unknown> = {}) => ({
  name: 'Email to SOC',
  description: 'Mails the SOC',
  notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL,
  notifier_configuration: emailConfiguration,
  authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_ADMIN }],
  ...overrides,
});
const webhookConfiguration = (overrides: Record<string, unknown> = {}) => configuration({
  name: 'Slack webhook',
  notifier_connector_id: NOTIFIER_CONNECTOR_WEBHOOK,
  notifier_configuration: bundleWebhook,
  ...overrides,
});
const givenCredentials = { url: URL_VALUE, 'header:Authorization': 'Bearer given', 'param:token': 'token-given' };
const filledWebhook = {
  ...bundleWebhook,
  url: URL_VALUE,
  headers: [{ attribute: 'Authorization', value: 'Bearer given' }, { attribute: 'Content-Type', value: 'application/json' }],
  params: [{ attribute: 'token', value: 'token-given' }],
};
const entities = {
  [GROUP_STANDARD]: { internal_id: GROUP_INTERNAL, standard_id: GROUP_STANDARD, entity_type: ENTITY_TYPE_GROUP },
  [USER_INTERNAL]: { internal_id: USER_INTERNAL, standard_id: 'user--x', entity_type: ENTITY_TYPE_USER },
  [GROUP_INTERNAL]: { internal_id: GROUP_INTERNAL, standard_id: GROUP_STANDARD, entity_type: ENTITY_TYPE_GROUP },
};
const existing = (overrides: Record<string, unknown> = {}) => ({
  id: 'notifier-id',
  name: 'Email to SOC',
  description: 'Mails the SOC',
  notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL,
  notifier_configuration: JSON.stringify(emailConfiguration),
  restricted_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
  ...overrides,
});
const existingWebhook = (overrides: Record<string, unknown> = {}) => existing({
  name: 'Slack webhook',
  notifier_connector_id: NOTIFIER_CONNECTOR_WEBHOOK,
  notifier_configuration: JSON.stringify({ ...bundleWebhook, url: URL_VALUE, headers: [{ attribute: 'Authorization', value: 'Bearer stored' }, { attribute: 'Content-Type', value: 'application/json' }], params: [{ attribute: 'token', value: 'token-stored' }] }),
  ...overrides,
});
const run = (config: unknown, options: Record<string, unknown> = {}) => importNotifier(context, user, config, { mode: ConfigImportMode.Overwrite, ...options } as never);
const editedValue = (key: string) => {
  const input = vi.mocked(notifierEdit).mock.calls[0][3];
  return input.find((edit) => edit.key === key)?.value;
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(findNotifiersByName).mockResolvedValue([]);
  vi.mocked(internalFindByIdsMapped).mockImplementation(async (_c, _u, ids) => (
    Object.fromEntries((ids as string[]).filter((id) => id in entities).map((id) => [id, entities[id as keyof typeof entities]])) as never
  ));
});

describe('importNotifier', () => {
  describe('validation', () => {
    it('refuses an invalid schema', async () => {
      const result = await run({ ...configuration(), name: '' });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('refuses an unknown connector', async () => {
      const result = await run(configuration({ notifier_connector_id: 'unknown-connector' }));
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(result.reason).toContain('Unknown notifier connector');
      expect(findNotifiersByName).not.toHaveBeenCalled();
    });

    it('refuses a configuration the schema of the connector rejects', async () => {
      const result = await run(configuration({ notifier_configuration: { title: 12 } }));
      expect(result).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('refuses an invalid webhook header once filled', async () => {
      const headers = [{ attribute: 'Bad Header', value: 'x' }];
      const result = await run(webhookConfiguration({ notifier_configuration: { ...bundleWebhook, headers } }), { credentials: givenCredentials });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(addNotifier).not.toHaveBeenCalled();
    });
  });

  describe('overwrite', () => {
    it('creates a notifier that does not exist, with its members by internal id and the view right', async () => {
      const result = await run(configuration());
      expect(result).toMatchObject({ status: 'created', exists: false, credentials: [] });
      expect(addNotifier).toHaveBeenCalledWith(liveContext, user, {
        name: 'Email to SOC',
        description: 'Mails the SOC',
        notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL,
        notifier_configuration: JSON.stringify(emailConfiguration),
        authorized_members: [{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }],
      });
    });

    it('creates a webhook with the credentials given', async () => {
      const result = await run(webhookConfiguration(), { credentials: givenCredentials });
      expect(result.status).toBe('created');
      expect(result.credentials?.map(({ key }) => key)).toEqual(['url', 'header:Authorization', 'param:token']);
      const created = vi.mocked(addNotifier).mock.calls[0][2];
      expect(JSON.parse(created.notifier_configuration)).toMatchObject({ url: URL_VALUE, headers: [{ value: 'Bearer given' }, { value: 'application/json' }], params: [{ value: 'token-given' }] });
    });

    it('keeps the whole platform as a member', async () => {
      await run(configuration({ authorized_members: [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_ADMIN }] }));
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members).toEqual([{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('writes nothing in a dry run, and reserves the name', async () => {
      const reservedNames = new Set<string>();
      expect(await run(configuration(), { dryRun: true, reservedNames })).toMatchObject({ status: 'created', exists: false });
      expect(addNotifier).not.toHaveBeenCalled();
      expect(reservedNames).toEqual(new Set(['Email to SOC']));
    });

    it('writes nothing in a dry run that overwrites', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing({ description: 'Other' })] as never);
      expect(await run(configuration(), { dryRun: true })).toMatchObject({ status: 'overwritten' });
      expect(notifierEdit).not.toHaveBeenCalled();
    });

    it('refuses a second notifier of the bundle with the same name', async () => {
      const result = await run(configuration(), { reservedNames: new Set(['Email to SOC']) });
      expect(result).toMatchObject({ status: 'failed', code: 'duplicate', exists: false });
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('refuses several notifiers that have the name', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing(), existing({ id: 'other-id' })] as never);
      expect(await run(configuration())).toMatchObject({ status: 'failed', code: 'ambiguous', exists: true });
      expect(notifierEdit).not.toHaveBeenCalled();
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('skips a notifier that has the same configuration, description and members', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing()] as never);
      expect(await run(configuration({ authorized_members: [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_ADMIN }] })))
        .toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
      expect(notifierEdit).not.toHaveBeenCalled();
    });

    it('overwrites a notifier that has another configuration, always sending the connector and the configuration', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing()] as never);
      const result = await run(configuration({ notifier_configuration: { title: 'Changed', template: 'Hello' } }));
      expect(result).toMatchObject({ status: 'overwritten', exists: true });
      expect(notifierEdit).toHaveBeenCalledWith(liveContext, user, 'notifier-id', [
        { key: 'notifier_connector_id', value: [NOTIFIER_CONNECTOR_EMAIL] },
        { key: 'notifier_configuration', value: [JSON.stringify({ title: 'Changed', template: 'Hello' })] },
      ]);
    });

    it('sends the connector and the configuration when only the description or the members change', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing({ restricted_members: [] })] as never);
      expect(await run(configuration({ description: 'New description' }))).toMatchObject({ status: 'overwritten' });
      const input = vi.mocked(notifierEdit).mock.calls[0][3];
      expect(input.map(({ key }) => key)).toEqual(['notifier_connector_id', 'notifier_configuration', 'description', 'restricted_members']);
      expect(input.every(({ key }) => !!schemaAttributesDefinition.getAttribute(ENTITY_TYPE_NOTIFIER, key))).toBe(true);
      expect(editedValue('notifier_configuration')).toEqual([JSON.stringify(emailConfiguration)]);
      expect(editedValue('description')).toEqual(['New description']);
      expect(editedValue('restricted_members')).toEqual([{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('keeps the members that are not groups nor organizations next to the ones of the bundle', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing({ restricted_members: [{ id: USER_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] })] as never);
      await run(configuration());
      expect(editedValue('restricted_members')).toEqual([{ id: USER_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }, { id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('keeps the stored url, headers and parameters of a webhook when none is given', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existingWebhook({ description: 'Other' })] as never);
      const result = await run(webhookConfiguration());
      expect(result).toMatchObject({ status: 'overwritten', exists: true });
      expect(result.credentials?.every(({ stored }) => stored)).toBe(true);
      expect(JSON.parse((editedValue('notifier_configuration') as string[])[0])).toMatchObject({
        url: URL_VALUE,
        headers: [{ attribute: 'Authorization', value: 'Bearer stored' }, { attribute: 'Content-Type', value: 'application/json' }],
        params: [{ attribute: 'token', value: 'token-stored' }],
      });
    });

    it('skips a webhook whose stored credentials already make the same configuration', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existingWebhook()] as never);
      expect(await run(webhookConfiguration())).toMatchObject({ status: 'skipped', code: 'unchanged' });
    });

    it('does not keep the stored headers when the given url points to another server, and says why', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existingWebhook()] as never);
      const result = await run(webhookConfiguration(), { credentials: { url: 'https://other.example.org/hook' } });
      expect(result).toMatchObject({ status: 'failed', code: 'credentials_required', exists: true });
      expect(result.reason).toContain(NOTIFIER_DESTINATION_CHANGED_REASON);
      expect(result.reason).toContain('header:Authorization');
      expect(notifierEdit).not.toHaveBeenCalled();
    });

    it('reports the destination change when every value is given', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existingWebhook()] as never);
      const result = await run(webhookConfiguration(), { credentials: { url: 'https://other.example.org/hook', 'header:Authorization': 'Bearer new' } });
      expect(result).toMatchObject({ status: 'overwritten', reason: NOTIFIER_DESTINATION_CHANGED_REASON });
      expect(JSON.parse((editedValue('notifier_configuration') as string[])[0])).toMatchObject({ params: [{ attribute: 'token', value: '' }] });
    });

    it('refuses a webhook without url when nothing gives it', async () => {
      const result = await run(webhookConfiguration());
      expect(result).toMatchObject({ status: 'failed', code: 'credentials_required', exists: false });
      expect(result.reason).toBe('Configuration to provide: url, header:Authorization');
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('refuses to add when the notifier exists in Add mode', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing()] as never);
      expect(await run(configuration(), { mode: ConfigImportMode.Add })).toMatchObject({ status: 'failed', code: 'exists', exists: true });
      expect(notifierEdit).not.toHaveBeenCalled();
    });

    it('creates in Add mode when the notifier does not exist', async () => {
      expect(await run(configuration(), { mode: ConfigImportMode.Add })).toMatchObject({ status: 'created', exists: false });
    });
  });

  describe('members', () => {
    it('leaves out a member that is not found and reports it', async () => {
      const members = [{ id: GROUP_STANDARD, access_right: MEMBER_ACCESS_RIGHT_VIEW }, { id: MISSING_GROUP, access_right: MEMBER_ACCESS_RIGHT_VIEW }];
      const result = await run(configuration({ authorized_members: members }));
      expect(result.status).toBe('created');
      expect(result.reason).toContain('Members not found, left out');
      expect(result.reason).toContain(MISSING_GROUP);
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members).toEqual([{ id: GROUP_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('does not take a user as a member, and never opens the notifier to everyone: the importing user is then its member', async () => {
      const result = await run(configuration({ authorized_members: [{ id: USER_INTERNAL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }));
      expect(result.reason).toContain(USER_INTERNAL);
      expect(result.reason).toContain(NOTIFIER_RESTRICTED_TO_IMPORTER_REASON);
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members).toEqual([{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('restricts an overwritten notifier to the importing user when none of its members is found', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing()] as never);
      const result = await run(configuration({ authorized_members: [{ id: MISSING_GROUP, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }));
      expect(result.reason).toContain(NOTIFIER_RESTRICTED_TO_IMPORTER_REASON);
      expect(editedValue('restricted_members')).toEqual([{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('does not restrict to the importing user when the members are planned by earlier items of a dry run', async () => {
      const planned = configuration({ authorized_members: [{ id: MISSING_GROUP, access_right: MEMBER_ACCESS_RIGHT_VIEW }] });
      const result = await run(planned, { dryRun: true, plannedIds: new Set([MISSING_GROUP]) });
      expect(result).toMatchObject({ status: 'created' });
      expect(result.reason).toBeUndefined();
    });

    it('keeps a notifier without members open, as it was exported', async () => {
      await run(configuration({ authorized_members: [] }));
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members).toEqual([]);
    });

    it('takes the importing user for CREATOR', async () => {
      const result = await run(configuration({ authorized_members: [{ id: MEMBER_ACCESS_CREATOR, access_right: MEMBER_ACCESS_RIGHT_VIEW }] }));
      expect(result.reason).toBeUndefined();
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members).toEqual([{ id: user.id, access_right: MEMBER_ACCESS_RIGHT_VIEW }]);
    });

    it('keeps the groups that restrict a member, written as view', async () => {
      const members = [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_ADMIN, groups_restriction_ids: [GROUP_STANDARD] }];
      await run(configuration({ authorized_members: members }));
      expect(vi.mocked(addNotifier).mock.calls[0][2].authorized_members)
        .toEqual([{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [GROUP_INTERNAL] }]);
    });

    it('overwrites a notifier whose only change is the groups that restrict a member', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing({ restricted_members: [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW }] })] as never);
      const members = [{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [GROUP_STANDARD] }];
      expect(await run(configuration({ authorized_members: members }))).toMatchObject({ status: 'overwritten' });
      expect(editedValue('restricted_members')).toEqual([{ id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW, groups_restriction_ids: [GROUP_INTERNAL] }]);
    });
  });

  describe('copy', () => {
    it('creates the notifier under its name when it is free', async () => {
      const result = await run(configuration(), { mode: ConfigImportMode.Copy });
      expect(result).toMatchObject({ status: 'created', exists: false });
      expect(vi.mocked(addNotifier).mock.calls[0][2].name).toBe('Email to SOC');
    });

    it('creates the notifier under a free name when the name is taken', async () => {
      vi.mocked(findNotifiersByName).mockImplementation(async (_c, _u, name) => (name === 'Email to SOC' ? [existing()] : []) as never);
      const result = await run(configuration(), { mode: ConfigImportMode.Copy });
      expect(result).toMatchObject({ status: 'created', exists: true });
      expect(result.reason).toContain('Added as "Email to SOC (1)"');
      expect(vi.mocked(addNotifier).mock.calls[0][2].name).toBe('Email to SOC (1)');
    });

    it('takes the names of the earlier items of a dry run into account, and reserves the one it takes', async () => {
      const reservedNames = new Set(['Email to SOC']);
      const result = await run(configuration(), { mode: ConfigImportMode.Copy, dryRun: true, reservedNames });
      expect(result.reason).toContain('Email to SOC (1)');
      expect(reservedNames).toEqual(new Set(['Email to SOC', 'Email to SOC (1)']));
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('does not keep the credentials of the notifier that has the name: a copy gets the ones given', async () => {
      vi.mocked(findNotifiersByName).mockImplementation(async (_c, _u, name) => (name === 'Slack webhook' ? [existingWebhook()] : []) as never);
      await run(webhookConfiguration(), { mode: ConfigImportMode.Copy, credentials: givenCredentials });
      const created = vi.mocked(addNotifier).mock.calls[0][2];
      expect(created.name).toBe('Slack webhook (1)');
      expect(JSON.parse(created.notifier_configuration)).toMatchObject(filledWebhook);
    });

    it('refuses a webhook copy that has no url, and tells what an overwrite would keep', async () => {
      vi.mocked(findNotifiersByName).mockImplementation(async (_c, _u, name) => (name === 'Slack webhook' ? [existingWebhook()] : []) as never);
      const result = await run(webhookConfiguration(), { mode: ConfigImportMode.Copy });
      expect(result).toMatchObject({ status: 'failed', code: 'credentials_required', exists: true });
      expect(result.credentials?.map(({ key, stored }) => ({ key, stored }))).toEqual([
        { key: 'url', stored: true },
        { key: 'header:Authorization', stored: true },
        { key: 'param:token', stored: true },
      ]);
      expect(addNotifier).not.toHaveBeenCalled();
    });

    it('refuses a copy when no free name is found', async () => {
      vi.mocked(findNotifiersByName).mockResolvedValue([existing()] as never);
      expect(await run(configuration(), { mode: ConfigImportMode.Copy })).toMatchObject({ status: 'failed', code: 'name_conflict', exists: true });
      expect(addNotifier).not.toHaveBeenCalled();
    });
  });
});
