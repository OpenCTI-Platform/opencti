import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, itemFile, metadataFile } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { entitySettingEditField, findByType } from '../../../../../src/modules/entitySetting/entitySetting-domain';
import { getAttributesConfiguration } from '../../../../../src/modules/entitySetting/entitySetting-utils';
import { fullEntitiesList } from '../../../../../src/database/middleware-loader';
import { ENTITY_TYPE_IDENTITY_INDIVIDUAL } from '../../../../../src/schema/stixDomainObject';
import type { BasicStoreEntity } from '../../../../../src/types/store';

const PREVIEW_MUTATION = gql`
  mutation ConfigPresetPartialAttributesPreview($file: Upload!, $type: ID!, $scope: String) {
    configPresetPartialImportPreview(file: $file, type: $type, scope: $scope) {
      default_mode
      type { key label modes items { key label exists conflict } }
    }
  }
`;
const IMPORT_MUTATION = gql`
  mutation ConfigPresetPartialAttributesImport($file: Upload!, $type: ID!, $items: [ID!]!, $scope: String) {
    configPresetPartialImport(file: $file, type: $type, items: $items, scope: $scope) {
      results { type key status reason code label }
      counts { created overwritten skipped failed }
    }
  }
`;

const UNKNOWN_AUTHOR_ID = 'identity--00000000-0000-4000-8000-000000000000';
const reportAttributes = (createdBy: string = UNKNOWN_AUTHOR_ID) => [
  { name: 'description', mandatory: true },
  { name: 'attributeOfANewerPlatform', mandatory: false },
  { name: 'createdBy', mandatory: false, default_values: [createdBy] },
];
const attributesFile = (type: string, attributes: Record<string, unknown>[], references?: Record<string, string>) => {
  return [`customization/attributes/${type}.json`, itemFile('customization.attributes', type, { target_type: type, attributes_configuration: attributes, ...(references ? { references } : {}) })] as const;
};
const zipUpload = async (report: Record<string, unknown>[] = reportAttributes(), references: Record<string, string> = { [UNKNOWN_AUTHOR_ID]: 'Unknown author' }) => {
  return createUploadFromBuffer(await buildZip(Object.fromEntries([
    ['metadata.json', metadataFile()],
    ['dependencies.json', '{}'],
    attributesFile('Report', report, references),
    attributesFile('Malware', [{ name: 'description', mandatory: true }]),
  ])), 'bundle.zip');
};
const preview = async (scope?: string) => queryAsAdmin({ query: PREVIEW_MUTATION, variables: { file: await zipUpload(), type: 'attributes', scope } });
const partialImport = async (items: string[], scope?: string, file?: Promise<unknown>) => {
  return queryAsAdmin({ query: IMPORT_MUTATION, variables: { file: await (file ?? zipUpload()), type: 'attributes', items, scope } });
};
const storedAttributes = async (type: string) => getAttributesConfiguration(await findByType(testContext, ADMIN_USER, type));

describe('Config preset partial import of attributes, scoped to an entity type', () => {
  const initial: Record<string, string | undefined> = {};

  beforeAll(async () => {
    for (const type of ['Report', 'Malware']) {
      initial[type] = (await findByType(testContext, ADMIN_USER, type)).attributes_configuration;
    }
  });

  afterAll(async () => {
    for (const type of ['Report', 'Malware']) {
      const entitySetting = await findByType(testContext, ADMIN_USER, type);
      await entitySettingEditField(testContext, ADMIN_USER, entitySetting.id, [{ key: 'attributes_configuration', value: [initial[type] ?? '[]'] }]);
    }
  });

  it('previews the attributes of the entity type only, that always exist and are overwritten', async () => {
    const { data, errors } = await preview('Report');
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImportPreview.default_mode).toEqual('OVERWRITE');
    expect(data?.configPresetPartialImportPreview.type).toMatchObject({
      key: 'attributes',
      label: 'Attributes',
      modes: ['OVERWRITE'],
      items: [{ key: 'Report', label: 'Report', exists: true, conflict: true }],
    });
  });

  it('imports the attributes of the entity type, without the unknown attribute and author, and nothing of the other types', async () => {
    const malwareBefore = await storedAttributes('Malware');
    const { data, errors } = await partialImport(['Report'], 'Report');
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImport.counts).toEqual({ created: 0, overwritten: 1, skipped: 0, failed: 0 });
    const reason = data?.configPresetPartialImport.results[0].reason;
    expect(reason).toContain('Attributes unknown on this platform, left out: attributeOfANewerPlatform');
    expect(reason).toContain('Default values not found on this platform, left out: Unknown author');
    expect(await storedAttributes('Report')).toEqual([{ name: 'description', mandatory: true }, { name: 'createdBy', mandatory: false }]);
    expect(await storedAttributes('Malware')).toEqual(malwareBefore);
  });

  it('skips attributes that are already the ones of the platform', async () => {
    const { data } = await partialImport(['Report'], 'Report');
    expect(data?.configPresetPartialImport.results[0]).toMatchObject({ status: 'SKIPPED', code: 'unchanged' });
  });

  it('resolves a default value given as a standard id to the internal id of the entity', async () => {
    const [author] = await fullEntitiesList<BasicStoreEntity>(testContext, ADMIN_USER, [ENTITY_TYPE_IDENTITY_INDIVIDUAL], { first: 1 });
    const file = zipUpload(reportAttributes(author.standard_id), { [author.standard_id]: 'Known author' });
    const { data, errors } = await partialImport(['Report'], 'Report', file);
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImport.counts).toEqual({ created: 0, overwritten: 1, skipped: 0, failed: 0 });
    expect(data?.configPresetPartialImport.results[0].reason).not.toContain('Default values not found');
    const createdBy = (await storedAttributes('Report'))?.find(({ name }) => name === 'createdBy');
    expect(createdBy?.default_values).toEqual([author.internal_id]);
  });
});
