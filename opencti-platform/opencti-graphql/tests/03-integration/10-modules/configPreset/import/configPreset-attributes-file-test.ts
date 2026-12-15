import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { createUploadFromBuffer, queryAsAdmin } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { entitySettingEditField, findByType } from '../../../../../src/modules/entitySetting/entitySetting-domain';
import { getAttributesConfiguration } from '../../../../../src/modules/entitySetting/entitySetting-utils';

const EXPORT_QUERY = gql`
  query AttributesConfigurationExport($targetType: String!) {
    entitySettingByType(targetType: $targetType) {
      attributesConfigurationExport
    }
  }
`;
const IMPORT_MUTATION = gql`
  mutation AttributesConfigurationImport($targetType: String!, $file: Upload!) {
    entitySettingAttributesConfigurationImport(targetType: $targetType, file: $file) {
      status
      reason
      entitySetting { target_type }
    }
  }
`;

const REPORT_ATTRIBUTES = [{ name: 'description', mandatory: true }];

const setAttributes = async (type: string, value: string) => {
  const entitySetting = await findByType(testContext, ADMIN_USER, type);
  await entitySettingEditField(testContext, ADMIN_USER, entitySetting.id, [{ key: 'attributes_configuration', value: [value] }]);
};
const storedAttributes = async (type: string) => getAttributesConfiguration(await findByType(testContext, ADMIN_USER, type));
const exportFile = async (type: string) => {
  const { data, errors } = await queryAsAdmin({ query: EXPORT_QUERY, variables: { targetType: type } });
  expect(errors).toBeUndefined();
  return data?.entitySettingByType.attributesConfigurationExport as string;
};
const importFile = async (type: string, content: string) => {
  const file = createUploadFromBuffer(Buffer.from(content), `${type}-attributes.json`, 'application/json');
  return queryAsAdmin({ query: IMPORT_MUTATION, variables: { targetType: type, file } });
};

describe('Attribute settings of one entity type as one JSON file', () => {
  let initial: string | undefined;

  beforeAll(async () => {
    initial = (await findByType(testContext, ADMIN_USER, 'Report')).attributes_configuration;
  });

  afterAll(async () => {
    await setAttributes('Report', initial ?? '[]');
  });

  it('exports the settings of the entity type as its configuration bundle entry', async () => {
    await setAttributes('Report', JSON.stringify(REPORT_ATTRIBUTES));
    const file = JSON.parse(await exportFile('Report'));
    expect(file).toMatchObject({
      type: 'customization.attributes',
      id: 'Report',
      configuration: { target_type: 'Report', attributes_configuration: REPORT_ATTRIBUTES },
    });
    expect(typeof file.openCTI_version).toBe('string');
  });

  it('imports the exported file back, then tells it is unchanged', async () => {
    const content = await exportFile('Report');
    await setAttributes('Report', '[]');
    const { data, errors } = await importFile('Report', content);
    expect(errors).toBeUndefined();
    expect(data?.entitySettingAttributesConfigurationImport).toEqual({ status: 'overwritten', reason: null, entitySetting: { target_type: 'Report' } });
    expect(await storedAttributes('Report')).toEqual(REPORT_ATTRIBUTES);
    const again = await importFile('Report', content);
    expect(again.data?.entitySettingAttributesConfigurationImport).toMatchObject({ status: 'unchanged', reason: null });
  });

  it('refuses the file of another entity type', async () => {
    const content = await exportFile('Malware');
    const { errors } = await importFile('Report', content);
    expect(errors?.[0].message).toEqual('The file holds the attribute settings of another entity type: Malware');
  });

  it('refuses a file that is not an attribute settings export', async () => {
    const notJson = await importFile('Report', 'not json');
    expect(notJson.errors?.[0].message).toEqual('The file is not a valid JSON file');
    const otherType = await importFile('Report', JSON.stringify({ openCTI_version: '7.0.0', type: 'customization.overviewLayouts', id: 'Report', configuration: {} }));
    expect(otherType.errors?.[0].message).toEqual('The file is not an attribute settings export');
  });
});
