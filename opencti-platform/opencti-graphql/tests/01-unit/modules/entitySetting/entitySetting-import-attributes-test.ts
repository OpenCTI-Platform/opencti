import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIdsMapped: vi.fn(),
}));
vi.mock('../../../../src/modules/entitySetting/entitySetting-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/entitySetting/entitySetting-domain')>()),
  findByType: vi.fn(),
  entitySettingEditField: vi.fn(),
  checkDefaultAuthorizedMembers: vi.fn(),
}));
vi.mock('../../../../src/modules/entitySetting/entitySetting-validators', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/entitySetting/entitySetting-validators')>()),
  validateEntitySettingUpdate: vi.fn(),
}));

import '../../../../src/modules/index';
import { internalFindByIdsMapped } from '../../../../src/database/middleware-loader';
import { checkDefaultAuthorizedMembers, entitySettingEditField, findByType } from '../../../../src/modules/entitySetting/entitySetting-domain';
import { validateEntitySettingUpdate } from '../../../../src/modules/entitySetting/entitySetting-validators';
import { importAttributesConfiguration } from '../../../../src/modules/entitySetting/entitySetting-import';
import { exportAttributesConfiguration, mapAttributeReferences } from '../../../../src/modules/entitySetting/entitySetting-export';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { defaultScale } from '../../../../src/modules/entitySetting/entitySetting-utils';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const overwrite = { mode: ConfigImportMode.Overwrite };

const ORG_STANDARD = 'identity--11111111-1111-4111-8111-111111111111';
const ORG_INTERNAL = 'a1111111-1111-4111-8111-111111111111';
const GROUP_STANDARD = 'group--22222222-2222-4222-8222-222222222222';
const GROUP_INTERNAL = 'a2222222-2222-4222-8222-222222222222';
const COPY_STANDARD = 'group--33333333-3333-4333-8333-333333333333';
const COPY_INTERNAL = 'a3333333-3333-4333-8333-333333333333';
const MALWARE_STANDARD = 'malware--44444444-4444-4444-8444-444444444444';

const entitySetting = (attributes: unknown[] = []) => ({ id: 'setting-id', target_type: 'Report', attributes_configuration: JSON.stringify(attributes) });
const configuration = (attributes: unknown[], references?: Record<string, string>) => ({ target_type: 'Report', attributes_configuration: attributes, ...(references ? { references } : {}) });
const member = (id: string, access_right = 'admin', groups_restriction_ids?: string[]) => JSON.stringify({ id, access_right, ...(groups_restriction_ids ? { groups_restriction_ids } : {}) });
const membersAttribute = (...values: string[]) => ({ name: 'restricted_members', mandatory: false, default_values: values });
const found = (...entities: Record<string, unknown>[]) => Object.fromEntries(entities.flatMap((entity) => [[entity.internal_id, entity], [entity.standard_id, entity]]));
const organization = { internal_id: ORG_INTERNAL, standard_id: ORG_STANDARD, entity_type: 'Organization', parent_types: ['Identity', 'Basic-Object'], name: 'ACME' };
const group = { internal_id: GROUP_INTERNAL, standard_id: GROUP_STANDARD, entity_type: 'Group', parent_types: ['Internal-Object'], name: 'SOC' };
const groupCopy = { internal_id: COPY_INTERNAL, standard_id: COPY_STANDARD, entity_type: 'Group', parent_types: ['Internal-Object'], name: 'SOC (1)' };

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(findByType).mockResolvedValue(entitySetting() as never);
  vi.mocked(internalFindByIdsMapped).mockResolvedValue({});
});

describe('importAttributesConfiguration', () => {
  it('fails an invalid configuration, and default authorized members that are not members', async () => {
    expect(await importAttributesConfiguration(context, user, { target_type: 'Report' }, overwrite)).toMatchObject({ status: 'failed', code: 'invalid' });
    const notMember = '{"id":"ALL","access_right":"admin","groups_restriction_ids":{}}';
    expect(await importAttributesConfiguration(context, user, configuration([membersAttribute(notMember)]), overwrite)).toMatchObject({ status: 'failed', code: 'invalid' });
    expect(await importAttributesConfiguration(context, user, configuration([membersAttribute('not json')]), overwrite)).toMatchObject({ status: 'failed', code: 'invalid' });
  });

  it('fails an entity type without attribute settings', async () => {
    const result = await importAttributesConfiguration(context, user, { target_type: 'Unknown-Type', attributes_configuration: [] }, overwrite);
    expect(result).toMatchObject({ status: 'failed', code: 'unknown_type', exists: false });
  });

  it('skips a copy', async () => {
    expect(await importAttributesConfiguration(context, user, configuration([]), { mode: ConfigImportMode.Copy })).toMatchObject({ status: 'skipped', code: 'not_overwrite' });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('leaves out and reports unknown attributes and default values that cannot be resolved, and writes the rest', async () => {
    vi.mocked(internalFindByIdsMapped).mockResolvedValue(found(organization, group));
    const result = await importAttributesConfiguration(context, user, configuration([
      { name: 'unknown_attribute', mandatory: true },
      { name: 'createdBy', mandatory: false, default_values: [ORG_STANDARD, 'identity--missing', GROUP_STANDARD] },
      { name: 'objectAssignee', mandatory: false, default_values: ['user--missing'] },
    ], { 'identity--missing': 'Ghost org' }), overwrite);
    expect(result).toMatchObject({ status: 'overwritten' });
    expect(result.reason).toContain('Attributes unknown on this platform, left out: unknown_attribute');
    // The group is found, but an author is an identity
    expect(result.reason).toContain(`Default values not found on this platform, left out: Ghost org, ${GROUP_STANDARD}, user--missing`);
    const value = JSON.stringify([
      { name: 'createdBy', mandatory: false, default_values: [ORG_INTERNAL] },
      { name: 'objectAssignee', mandatory: false },
    ]);
    expect(entitySettingEditField).toHaveBeenCalledWith(context, user, 'setting-id', [{ key: 'attributes_configuration', value: [value] }]);
  });

  it('reports the attributes the configuration does not list as reset to their default', async () => {
    vi.mocked(findByType).mockResolvedValue(entitySetting([{ name: 'description', mandatory: true }, { name: 'name', mandatory: true }]) as never);
    const result = await importAttributesConfiguration(context, user, configuration([{ name: 'name', mandatory: true }]), overwrite);
    expect(result).toMatchObject({ status: 'overwritten', reason: 'Attributes reset to their default: description' });
  });

  it('skips the same configuration in another order, without writing', async () => {
    vi.mocked(findByType).mockResolvedValue(entitySetting([{ name: 'description', mandatory: true }, { name: 'name', mandatory: false }]) as never);
    const result = await importAttributesConfiguration(context, user, configuration([{ name: 'name', mandatory: false }, { name: 'description', mandatory: true }]), overwrite);
    expect(result).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('refuses the item when a default authorized member or one of its restrictions is not found, or is of a wrong type', async () => {
    const attributes = (...values: string[]) => configuration([membersAttribute(...values)], { [GROUP_STANDARD]: 'SOC' });
    const missing = await importAttributesConfiguration(context, user, attributes(member('ALL', 'view', [GROUP_STANDARD])), overwrite);
    expect(missing).toMatchObject({ status: 'failed', code: 'authorized_members_missing', reason: 'Default authorized members not found on this platform: SOC' });
    vi.mocked(internalFindByIdsMapped).mockResolvedValue(found({ internal_id: 'malware-internal', standard_id: MALWARE_STANDARD, entity_type: 'Malware', parent_types: ['Stix-Domain-Object'] }));
    expect(await importAttributesConfiguration(context, user, attributes(member(MALWARE_STANDARD)), overwrite)).toMatchObject({ code: 'authorized_members_missing' });
    expect(await importAttributesConfiguration(context, user, attributes(member('ALL', 'view', [MALWARE_STANDARD])), overwrite)).toMatchObject({ code: 'authorized_members_missing' });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('resolves a group restriction through the targets, and refuses one that is not written', async () => {
    vi.mocked(internalFindByIdsMapped).mockResolvedValue(found(groupCopy));
    const attributes = configuration([membersAttribute(member(ORG_STANDARD, 'admin', [GROUP_STANDARD]))]);
    vi.mocked(internalFindByIdsMapped).mockResolvedValue(found(organization, groupCopy));
    const copied = await importAttributesConfiguration(context, user, attributes, { ...overwrite, targets: new Map([[GROUP_STANDARD, COPY_STANDARD]]) });
    expect(copied).toMatchObject({ status: 'overwritten' });
    expect(internalFindByIdsMapped).toHaveBeenCalledWith(context, expect.anything(), expect.arrayContaining([ORG_STANDARD, COPY_STANDARD]), { mapWithAllIds: true });
    expect(entitySettingEditField).toHaveBeenCalledWith(context, user, 'setting-id', [{
      key: 'attributes_configuration',
      value: [JSON.stringify([membersAttribute(member(ORG_INTERNAL, 'admin', [COPY_INTERNAL]))])],
    }]);
    const notWritten = await importAttributesConfiguration(context, user, attributes, { ...overwrite, targets: new Map([[GROUP_STANDARD, null]]) });
    expect(notWritten).toMatchObject({ status: 'failed', code: 'authorized_members_missing' });
    expect(entitySettingEditField).toHaveBeenCalledTimes(1);
  });

  describe('on a dry run with the ids the earlier items create', () => {
    const dryRun = (plannedIds: string[]) => ({ ...overwrite, dryRun: true, plannedIds: new Set(plannedIds) });

    it('does not check the admin when a planned group is the admin, and never writes', async () => {
      const result = await importAttributesConfiguration(context, user, configuration([membersAttribute(member(GROUP_STANDARD, 'admin'))]), dryRun([GROUP_STANDARD]));
      expect(result).toMatchObject({ status: 'overwritten' });
      expect(checkDefaultAuthorizedMembers).not.toHaveBeenCalled();
      expect(entitySettingEditField).not.toHaveBeenCalled();
    });

    it('checks the admin when the planned group only has a view access', async () => {
      const result = await importAttributesConfiguration(context, user, configuration([membersAttribute(member(GROUP_STANDARD, 'view'))]), dryRun([GROUP_STANDARD]));
      expect(result).toMatchObject({ status: 'overwritten' });
      expect(checkDefaultAuthorizedMembers).toHaveBeenCalledTimes(1);
      expect(entitySettingEditField).not.toHaveBeenCalled();
    });

    it('does not keep a planned id when it is not a dry run', async () => {
      const result = await importAttributesConfiguration(context, user, configuration([membersAttribute(member(GROUP_STANDARD, 'admin'))]), { ...overwrite, plannedIds: new Set([GROUP_STANDARD]) });
      expect(result).toMatchObject({ status: 'failed', code: 'authorized_members_missing' });
    });
  });

  it('refuses the item with the reason of the module', async () => {
    vi.mocked(validateEntitySettingUpdate).mockRejectedValue(new Error('This attribute is not customizable'));
    const result = await importAttributesConfiguration(context, user, configuration([{ name: 'name', mandatory: true }]), overwrite);
    expect(result).toMatchObject({ status: 'failed', code: 'invalid_settings', reason: 'This attribute is not customizable', exists: true });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });
});

describe('exportAttributesConfiguration', () => {
  it('writes the ids as standard ids with their names, and keeps what it cannot map', async () => {
    vi.mocked(internalFindByIdsMapped).mockResolvedValue(found(organization, group));
    const setting = entitySetting([
      { name: 'createdBy', default_values: [ORG_INTERNAL, 'a9999999-9999-4999-8999-999999999999'] },
      { name: 'restricted_members', mandatory: true, default_values: [member('ALL', 'view'), member('CREATOR', 'admin'), member(GROUP_INTERNAL, 'edit', [GROUP_INTERNAL])] },
      { name: 'description' },
    ]);
    const result = await exportAttributesConfiguration(context, setting as never);
    expect(result).toEqual({
      target_type: 'Report',
      attributes_configuration: [
        { name: 'createdBy', mandatory: false, default_values: [ORG_STANDARD, 'a9999999-9999-4999-8999-999999999999'] },
        { name: 'restricted_members', mandatory: true, default_values: [member('ALL', 'view'), member('CREATOR', 'admin'), member(GROUP_STANDARD, 'edit', [GROUP_STANDARD])] },
        { name: 'description', mandatory: false },
      ],
      references: { [ORG_STANDARD]: 'ACME', [GROUP_STANDARD]: 'SOC' },
    });
  });

  it('has no references when nothing is mapped', async () => {
    expect(await exportAttributesConfiguration(context, entitySetting([{ name: 'name', mandatory: true }]) as never))
      .toEqual({ target_type: 'Report', attributes_configuration: [{ name: 'name', mandatory: true }] });
    expect(internalFindByIdsMapped).not.toHaveBeenCalled();
  });
});

describe('attributes round trip', () => {
  it('imports what it exported for the default confidence scale, and drops unknown scale keys', async () => {
    const scale = JSON.parse(defaultScale);
    const exported = await exportAttributesConfiguration(context, entitySetting([{ name: 'confidence', mandatory: true, scale }]) as never);
    const legacy = { local_config: { ...scale.local_config, legacy: true, min: { ...scale.local_config.min, color: '#ff980080', legacy: true } }, legacy: true };
    const withLegacy = { ...exported, attributes_configuration: [{ ...exported.attributes_configuration[0], scale: legacy }] };
    expect(await importAttributesConfiguration(context, user, exported, overwrite)).toMatchObject({ status: 'overwritten' });
    expect(entitySettingEditField).toHaveBeenLastCalledWith(context, user, 'setting-id', [{ key: 'attributes_configuration', value: [JSON.stringify([{ name: 'confidence', mandatory: true, scale }])] }]);
    expect(await importAttributesConfiguration(context, user, withLegacy, overwrite)).toMatchObject({ status: 'overwritten' });
    const expected = { local_config: { ...scale.local_config, min: { ...scale.local_config.min, color: '#ff980080' } } };
    expect(entitySettingEditField).toHaveBeenLastCalledWith(context, user, 'setting-id', [{ key: 'attributes_configuration', value: [JSON.stringify([{ name: 'confidence', mandatory: true, scale: expected }])] }]);
  });

  it.each(['', 'red'])('fails a scale with the color %j', async (color) => {
    const scale = JSON.parse(defaultScale);
    const invalid = { local_config: { ...scale.local_config, min: { ...scale.local_config.min, color } } };
    expect(await importAttributesConfiguration(context, user, configuration([{ name: 'confidence', mandatory: true, scale: invalid }]), overwrite))
      .toMatchObject({ status: 'failed', code: 'invalid' });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });
});

describe('mapAttributeReferences', () => {
  it('drops a member whose restriction is unmapped, and keeps the others', () => {
    const attribute = membersAttribute(member('user-1', 'admin', ['g1', 'g2']), member('user-2', 'view', ['g1']), member('ALL', 'view'));
    const mapped = mapAttributeReferences('Report', attribute, ({ id }) => (id === 'g2' ? undefined : `mapped-${id}`));
    expect(mapped.default_values).toEqual([member('mapped-user-2', 'view', ['mapped-g1']), member('ALL', 'view')]);
  });

  it('removes the default values when none is left', () => {
    expect(mapAttributeReferences('Report', membersAttribute(member('user-1')), () => undefined)).toEqual({ name: 'restricted_members', mandatory: false });
  });
});
