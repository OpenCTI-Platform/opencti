import { Readable } from 'node:stream';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { testJsonIngestionMapping } from '../../../../src/modules/ingestion/ingestion-json-domain';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { IngestionAuthType, type IngestionJsonAddInput } from '../../../../src/generated/graphql';
import { enableJsonMapperFormulas } from '../../../utils/jsonMapper';
import * as jsonMapperDomain from '../../../../src/modules/internal/jsonMapper/jsonMapper-domain';
import * as loader from '../../../../src/database/middleware-loader';
import * as middleware from '../../../../src/database/middleware';
import * as httpClientModule from '../../../../src/utils/http-client';
import { representationsFormulaMatrix, stixBundleDataFormulaMatrix } from './ingestionManager-testData/ingestion-json-data';

const { createJsonMapper, deleteJsonMapper, fieldPatchJsonMapper, jsonMapperExport, jsonMapperImport, jsonMapperTest } = jsonMapperDomain;

const upload = (content: string, createReadStream = () => Readable.from(Buffer.from(content))) => Promise.resolve({
  createReadStream,
  filename: 'file.json',
  mimeType: 'application/json',
}) as any;

describe('Ingestion Json domain - mapper configuration', () => {
  const name = 'STIX Bundle Mapper';
  const representations = representationsFormulaMatrix.map((rep) => ({
    ...rep,
    attributes: rep.attributes.filter((attribute) => attribute.mode !== 'complex'),
  }));
  const formulas = JSON.stringify(representationsFormulaMatrix);
  const exportedMapper = (configuration: object) => JSON.stringify({ openCTI_version: '6.9.0', type: 'jsonMapper', configuration });
  let mapperId: string;

  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, { name, representations: JSON.stringify(representations) });
    mapperId = mapper.id;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    if (mapperId) await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
  });

  it('rejects formulas on creation and edition', async () => {
    await expect(createJsonMapper(testContext, ADMIN_USER, { name, representations: formulas })).rejects.toThrow('Complex JSON mapper attributes');
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [formulas] }]))
      .rejects.toThrow('Complex JSON mapper attributes');
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'name', value: ['Updated STIX Bundle Mapper'] }]))
      .resolves.toMatchObject({ name: 'Updated STIX Bundle Mapper' });
  });

  it('rejects formulas on import and keeps importing supported mappers', async () => {
    const create = vi.spyOn(middleware, 'createEntity');
    const variables = [{ name: 'level', path: { formula: '1' } }];
    await expect(jsonMapperImport(testContext, ADMIN_USER, upload(exportedMapper({ name, representations: representationsFormulaMatrix, variables: [] }))))
      .rejects.toThrow('Complex JSON mapper attributes');
    await expect(jsonMapperImport(testContext, ADMIN_USER, upload(exportedMapper({ name, representations, variables }))))
      .rejects.toThrow('JSON mapper variables');
    expect(create).not.toHaveBeenCalled();

    const importedId = await jsonMapperImport(testContext, ADMIN_USER, upload(exportedMapper({ name: 'Imported mapper', representations, variables: [] })));
    try {
      const imported = await jsonMapperDomain.findById(testContext, ADMIN_USER, importedId);
      expect(JSON.parse(imported.representations)).toEqual(representations);
    } finally {
      await deleteJsonMapper(testContext, ADMIN_USER, importedId);
    }
  });

  it('preserves a stored formula mapper when the editor submits only supported fields', async () => {
    const stored = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    const legacy = { ...stored, representations: formulas };
    vi.spyOn(loader, 'storeLoadById').mockResolvedValueOnce(legacy);
    const update = vi.spyOn(middleware, 'updateAttribute');
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [JSON.stringify(representations)] }]))
      .rejects.toThrow('Complex JSON mapper attributes');
    expect(update).not.toHaveBeenCalled();
    const exported = JSON.parse(await jsonMapperExport(testContext, ADMIN_USER, legacy));
    expect(exported.configuration.representations).toEqual(representationsFormulaMatrix);
  });

  it('allows repairing a stored mapper with an invalid formula once formulas are enabled', async () => {
    enableJsonMapperFormulas();
    const stored = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    const invalid = JSON.stringify(representations.map((rep) => ({ ...rep, attributes: [{ key: 'name', mode: 'complex', complex_path: { formula: '1; 2' } }] })));
    const broken = { ...stored, representations: invalid };
    const load = vi.spyOn(loader, 'storeLoadById').mockResolvedValueOnce(broken);
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [invalid] }]))
      .rejects.toThrow('single expression');
    expect(load).not.toHaveBeenCalled();
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [JSON.stringify(representations)] }]))
      .resolves.toMatchObject({ id: mapperId });
    expect(load).toHaveBeenCalled();
  });

  it('previews supported mappers and refuses formulas before reading the file', async () => {
    const result = await jsonMapperTest(testContext, ADMIN_USER, JSON.stringify({ name, representations }), upload(stixBundleDataFormulaMatrix));
    expect(result).toMatchObject({ nbEntities: 4, nbRelationships: 0 });
    const objects = JSON.parse(result.objects);
    const organization = objects.find((object: { type: string }) => object.type === 'identity');
    expect(objects).toContainEqual(expect.objectContaining({ name: '7-Zip', created_by_ref: organization.id }));

    const createReadStream = vi.fn();
    const file = upload('', createReadStream);
    await expect(jsonMapperTest(testContext, ADMIN_USER, JSON.stringify({ name, representations: representationsFormulaMatrix }), file))
      .rejects.toThrow('Complex JSON mapper attributes');
    await expect(jsonMapperTest(testContext, ADMIN_USER, 'invalid', file)).rejects.toThrow('Could not parse JSON mapper configuration');
    expect(createReadStream).not.toHaveBeenCalled();
  });

  it('previews formulas once enabled', async () => {
    enableJsonMapperFormulas();
    const result = await jsonMapperTest(testContext, ADMIN_USER, JSON.stringify({ name, representations: representationsFormulaMatrix }), upload(stixBundleDataFormulaMatrix));
    expect(result).toMatchObject({ nbEntities: 4, nbRelationships: 0 });
    expect(JSON.parse(result.objects)).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: 'AlienVault', description: 'Organization: AlienVault (reliability: C - Fairly reliable)' }),
      expect.objectContaining({ name: '3proxy', confidence: 75 }),
    ]));
  });

  it('fetches records for a stored formula mapper only after opt-in', async () => {
    const stored = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    vi.spyOn(jsonMapperDomain, 'findById').mockResolvedValue({ ...stored, representations: formulas });
    const request = vi.fn().mockResolvedValue({ data: JSON.parse(stixBundleDataFormulaMatrix), headers: {} });
    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue({ call: request } as never);
    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Feed using a formula mapper',
      uri: 'https://example.com/feed.json',
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
      user_id: ADMIN_USER.id,
    };
    await expect(testJsonIngestionMapping(testContext, ADMIN_USER, input)).rejects.toThrow('Complex JSON mapper attributes');
    expect(request).not.toHaveBeenCalled();

    enableJsonMapperFormulas();
    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);
    expect(request).toHaveBeenCalledOnce();
    expect(JSON.parse(result.objects)).toContainEqual(expect.objectContaining({ name: '3proxy', confidence: 75 }));
  });

  it('maps every page of a feed with sub pages', async () => {
    const page = (toolName: string, next?: string) => ({ data: { objects: [{ type: 'tool', name: toolName }], next }, headers: {} });
    const request = vi.fn()
      .mockResolvedValueOnce(page('tool-page-1', 'https://example.com/feed.json?page=2'))
      .mockResolvedValueOnce(page('tool-page-2'));
    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue({ call: request } as never);
    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, {
      authentication_type: IngestionAuthType.None,
      name: 'Feed with sub pages',
      uri: 'https://example.com/feed.json',
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
      user_id: ADMIN_USER.id,
      pagination_with_sub_page: true,
      pagination_with_sub_page_attribute_path: '$.next',
    });
    expect(request).toHaveBeenCalledTimes(2);
    expect(JSON.parse(result.objects).map((object: { name: string }) => object.name)).toEqual(['tool-page-1', 'tool-page-2']);
  });
});
