import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const flags = vi.hoisted(() => ({ enabled: [] as string[] }));
vi.mock('../../../../src/config/conf', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/config/conf')>()),
  isFeatureEnabled: (feature: string) => flags.enabled.includes(feature),
}));
// The contract is about the flag: a family of the Enterprise Edition has its license here
vi.mock('../../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/enterprise-edition/ee')>()),
  isEnterpriseEditionUpToDate: vi.fn(async () => true),
}));

import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../src/config/conf';
import { CONFIG_PRESET_FAMILIES, getConfigPresetFamilies, isConfigPresetFamilyAvailable } from '../../../../src/modules/configPreset/configPreset-registry';
import { findConfigPresetExportableTypes, resolveConfigPresetSelections } from '../../../../src/modules/configPreset/export/configPreset-export-domain';
import { readConfigPresetBundle } from '../../../../src/modules/configPreset/import/configPreset-import-bundle';
import { findConfigPresetFamily } from '../../../../src/modules/configPreset/import/configPreset-import-utils';
import { buildZip, itemFile, metadataFile } from '../../../utils/configPresetBundle';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id', capabilities: [{ name: 'BYPASS' }] } as unknown as AuthUser;

const EMPTY_PAGE = { edges: [], pageInfo: { startCursor: '', endCursor: '', hasNextPage: false, hasPreviousPage: false, globalCount: 0 } };

const registered = [...CONFIG_PRESET_FAMILIES];

// A family of the configuration presets added after the first version, and one item of it as a platform with the flag on exports it
const V2_FAMILIES = [
  {
    familyId: 'overviewLayouts',
    itemPath: 'customization/overview_layout/Report.json',
    itemType: 'customization.overviewLayouts',
    configuration: { target_type: 'Report', overview_layout_customization: [{ key: 'details', width: 6 }] },
  },
  {
    familyId: 'workflows',
    itemPath: 'customization/workflows/Report.json',
    itemType: 'customization.workflows',
    configuration: { target_type: 'Report', scope: 'GLOBAL', name: 'Report', definition: { initialState: 'NEW', states: [], transitions: [] } },
  },
  {
    familyId: 'savedFilters',
    itemPath: 'customization/saved_filters/Report.json',
    itemType: 'customization.savedFilters',
    configuration: { name: 'Report', scope: 'reports', filters: { mode: 'and', filters: [], filterGroups: [] }, authorized_members: [] },
  },
  {
    familyId: 'authenticationSettings',
    itemPath: 'security_access/Report.json',
    itemType: 'securityAccess.authenticationSettings',
    configuration: { local_auth: { enabled: true }, cert_auth: null, headers_auth: null },
  },
  {
    familyId: 'authenticationProviders',
    itemPath: 'security_access/authentications/Report.json',
    itemType: 'securityAccess.authenticationProviders',
    configuration: {
      name: 'Report',
      type: 'OIDC',
      configuration: { issuer: 'https://sso.example.com', client_id: 'opencti', user_info_mapping: { email_expr: 'email', name_expr: 'name' }, groups_mapping: {}, organizations_mapping: {} },
    },
  },
];

// The contract of a family behind a feature flag: with the flag off the platform does not know it at all.
// Only this family is in the registry: the contract is about it, not about what the other families read.
describe.each(V2_FAMILIES)('Contract of the $familyId family behind a feature flag', ({ familyId: FAMILY_ID, itemPath: ITEM_PATH, itemType, configuration }) => {
  const family = () => registered.find(({ id }) => id === FAMILY_ID)!;
  const bundleWithItem = () => buildZip({ 'metadata.json': metadataFile(), [ITEM_PATH]: itemFile(itemType, 'Report', configuration) });

  beforeAll(() => {
    CONFIG_PRESET_FAMILIES.splice(0, CONFIG_PRESET_FAMILIES.length, family());
  });

  afterAll(() => {
    CONFIG_PRESET_FAMILIES.splice(0, CONFIG_PRESET_FAMILIES.length, ...registered);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('is declared with the flag of the configuration presets added after the first version', () => {
    expect(family().featureFlag).toEqual(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  describe('with the flag off', () => {
    beforeEach(() => {
      flags.enabled = ['CONFIG_PRESET'];
    });

    it('is not a family the platform knows', async () => {
      expect(getConfigPresetFamilies()).toEqual([]);
      expect(await isConfigPresetFamilyAvailable(context, family())).toBe(false);
    });

    it('is absent from the exportable types, and its items are never read', async () => {
      const listItems = vi.spyOn(family(), 'listItems');
      expect(await findConfigPresetExportableTypes(context, user)).toEqual([]);
      expect(listItems).not.toHaveBeenCalled();
    });

    it('cannot be exported: its type is unknown, and its items are never read', async () => {
      const resolveItems = vi.spyOn(family(), 'resolveItems');
      await expect(resolveConfigPresetSelections(context, user, [{ type: FAMILY_ID, items: null }]))
        .rejects.toThrow('Unknown configuration preset type');
      expect(resolveItems).not.toHaveBeenCalled();
    });

    it('cannot be the type of a partial import: its type is unknown', () => {
      expect(() => findConfigPresetFamily(FAMILY_ID)).toThrow('Unknown configuration preset type');
    });

    it('has its items ignored by the bundle reader, as a family of a newer platform', async () => {
      const bundle = await readConfigPresetBundle(await bundleWithItem());
      expect(bundle.items).toEqual([]);
      expect(bundle.ignored).toEqual([ITEM_PATH]);
    });
  });

  describe('with the flag on', () => {
    beforeEach(() => {
      flags.enabled = ['CONFIG_PRESET', CONFIG_PRESET_V2_FEATURE_FLAG];
    });

    it('is a family the platform knows', async () => {
      expect(getConfigPresetFamilies().map(({ id }) => id)).toEqual([FAMILY_ID]);
      expect(await isConfigPresetFamilyAvailable(context, family())).toBe(true);
    });

    it('is listed by the export and can be the type of a partial import', async () => {
      vi.spyOn(family(), 'listItems').mockResolvedValue(EMPTY_PAGE);
      expect((await findConfigPresetExportableTypes(context, user)).map(({ key }) => key)).toEqual([FAMILY_ID]);
      expect(findConfigPresetFamily(FAMILY_ID).id).toEqual(FAMILY_ID);
    });

    it('has its items read from a bundle', async () => {
      const bundle = await readConfigPresetBundle(await bundleWithItem());
      expect(bundle.items.map(({ type, id }) => `${type}/${id}`)).toEqual([`${FAMILY_ID}/Report`]);
      expect(bundle.ignored).toEqual([]);
    });
  });
});
