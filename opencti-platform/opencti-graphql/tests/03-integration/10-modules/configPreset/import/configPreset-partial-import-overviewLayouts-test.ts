import { afterAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, itemFile, metadataFile } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { entitySettingEditField, findByType, getOverviewLayoutCustomization } from '../../../../../src/modules/entitySetting/entitySetting-domain';
import { schemaOverviewLayoutCustomization } from '../../../../../src/schema/schema-overviewLayoutCustomization';

const PREVIEW_MUTATION = gql`
  mutation ConfigPresetPartialOverviewLayoutsPreview($file: Upload!, $type: ID!, $scope: String) {
    configPresetPartialImportPreview(file: $file, type: $type, scope: $scope) {
      default_mode
      type { key label modes items { key label exists conflict } }
    }
  }
`;
const IMPORT_MUTATION = gql`
  mutation ConfigPresetPartialOverviewLayoutsImport($file: Upload!, $type: ID!, $items: [ID!]!, $scope: String) {
    configPresetPartialImport(file: $file, type: $type, items: $items, scope: $scope) {
      results { type key status reason code label }
      counts { created overwritten skipped failed }
    }
  }
`;

const reportDefault = () => (schemaOverviewLayoutCustomization.get('Report') ?? []).map(({ key, width }) => ({ key, width }));
// The default widgets of Report, the last one first and full width, with a widget this platform does not know
const reportLayout = () => {
  const widgets = reportDefault();
  const last = widgets[widgets.length - 1];
  return [{ key: last.key, width: 12 }, { key: 'widgetOfANewerPlatform', width: 6 }, ...widgets.slice(0, -1)];
};
const layoutFile = (type: string, widgets: { key: string; width: number }[]) => {
  return [`customization/overview_layout/${type}.json`, itemFile('customization.overviewLayouts', type, { target_type: type, overview_layout_customization: widgets })] as const;
};
const zipUpload = async () => createUploadFromBuffer(await buildZip(Object.fromEntries([
  ['metadata.json', metadataFile()],
  ['dependencies.json', '{}'],
  layoutFile('Report', reportLayout()),
  layoutFile('Malware', (schemaOverviewLayoutCustomization.get('Malware') ?? []).map(({ key }) => ({ key, width: 12 }))),
])), 'bundle.zip');
const preview = async (scope?: string) => queryAsAdmin({ query: PREVIEW_MUTATION, variables: { file: await zipUpload(), type: 'overviewLayouts', scope } });
const partialImport = async (items: string[], scope?: string) => {
  return queryAsAdmin({ query: IMPORT_MUTATION, variables: { file: await zipUpload(), type: 'overviewLayouts', items, scope } });
};

describe('Config preset partial import of overview layouts, scoped to an entity type', () => {
  afterAll(async () => {
    for (const type of ['Report', 'Malware']) {
      const entitySetting = await findByType(testContext, ADMIN_USER, type);
      await entitySettingEditField(testContext, ADMIN_USER, entitySetting.id, [{ key: 'overview_layout_customization', value: [null] }]);
    }
  });

  it('previews the layout of the entity type only, that always exists and is overwritten', async () => {
    const { data, errors } = await preview('Report');
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImportPreview.default_mode).toEqual('OVERWRITE');
    expect(data?.configPresetPartialImportPreview.type).toMatchObject({
      key: 'overviewLayouts',
      label: 'Overview layouts',
      modes: ['OVERWRITE'],
      items: [{ key: 'Report', label: 'Report', exists: true, conflict: true }],
    });
  });

  it('imports the layout of the entity type, without the unknown widget, and nothing of the other types', async () => {
    const { data, errors } = await partialImport(['Report'], 'Report');
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImport.counts).toEqual({ created: 0, overwritten: 1, skipped: 0, failed: 0 });
    expect(data?.configPresetPartialImport.results[0].reason).toEqual('Widgets unknown on this platform, left out: widgetOfANewerPlatform');
    const report = await findByType(testContext, ADMIN_USER, 'Report');
    expect(getOverviewLayoutCustomization(report)?.map(({ key, width }) => ({ key, width })))
      .toEqual(reportLayout().filter(({ key }) => key !== 'widgetOfANewerPlatform'));
    const malware = await findByType(testContext, ADMIN_USER, 'Malware');
    expect(malware.overview_layout_customization?.filter(Boolean) ?? []).toEqual([]);
  });

  it('skips a layout that is already the one of the platform', async () => {
    const { data } = await partialImport(['Report'], 'Report');
    expect(data?.configPresetPartialImport.results[0]).toMatchObject({ status: 'SKIPPED', code: 'unchanged' });
  });
});
