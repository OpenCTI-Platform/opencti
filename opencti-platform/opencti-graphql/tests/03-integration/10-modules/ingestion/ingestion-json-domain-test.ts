import * as http from 'node:http';
import { type AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  addIngestionJson,
  deleteIngestionJson,
  editIngestionJson,
  executeJsonQuery,
  ingestionJsonEditField,
  testJsonIngestionMapping,
} from '../../../../src/modules/ingestion/ingestion-json-domain';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { type EditInput, IngestionAuthType, type IngestionJsonAddInput, JsonMapperRepresentationType } from '../../../../src/generated/graphql';
import { enableJsonMapperFormulas } from '../../../utils/jsonMapper';
import * as uriDenyListConfigMock from '../../../../src/config/uriDenyList';
import { parseJsonMapper, validateJsonMapper } from '../../../../src/modules/internal/jsonMapper/jsonMapper-utils';
import * as jsonMapperDomain from '../../../../src/modules/internal/jsonMapper/jsonMapper-domain';
import * as loader from '../../../../src/database/middleware-loader';
import * as middleware from '../../../../src/database/middleware';
import * as httpClientModule from '../../../../src/utils/http-client';
import type { BasicStoreEntityIngestionJson } from '../../../../src/modules/ingestion/ingestion-types';
import {
  createJsonMapper,
  createJsonMapperFromConfiguration,
  fieldPatchJsonMapper,
  deleteJsonMapper,
  JSON_MAPPER_TEST_MAX_OBJECTS_PER_REPRESENTATION,
  JSON_MAPPER_TEST_MAX_RECORDS,
  jsonMapperTest,
} from '../../../../src/modules/internal/jsonMapper/jsonMapper-domain';
import type { FileUploadData } from '../../../../src/database/file-storage';
import { regexpTestData, representationsFormulaMatrix, representationsRegExpr, stixBundleDataFormulaMatrix } from './ingestionManager-testData/ingestion-json-data';
import { ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL } from '../../../../src/schema/stixDomainObject';

const startTestServer = (handler: (req: http.IncomingMessage, res: http.ServerResponse) => void): Promise<{ server: http.Server; baseUrl: string }> => {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
    server.on('error', reject);
  });
};

const stopTestServer = (server: http.Server): Promise<void> => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));

describe('Ingestion Json domain - Deny list coverage', async () => {
  let myJsonFeed: BasicStoreEntityIngestionJson;
  let editFeed: BasicStoreEntityIngestionJson;

  afterAll(async () => {
    if (myJsonFeed?.id) await deleteIngestionJson(testContext, ADMIN_USER, myJsonFeed.id);
    if (editFeed?.id) await deleteIngestionJson(testContext, ADMIN_USER, editFeed.id);
    vi.restoreAllMocks();
  });

  it('should be able to create a JSON feed with an allowed URI, and refused field patch of denied URL', async () => {
    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue(['*.denied.com']);

    const creationInput: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Test JSON feed deny list',
      uri: 'https://example.allowed.com/json-feed',
      user_id: ADMIN_USER.id,
      json_mapper_id: 'fake-mapper-id',
      verb: 'GET',
    };
    myJsonFeed = await addIngestionJson(testContext, ADMIN_USER, creationInput) as unknown as BasicStoreEntityIngestionJson;

    const fieldPatchInput: EditInput[] = [{
      key: 'uri',
      value: ['https://example.denied.com/json-feed'],
    }];
    await expect(ingestionJsonEditField(testContext, ADMIN_USER, myJsonFeed.id, fieldPatchInput))
      .rejects.toThrow('This URI is not allowed for ingestion.');
  });

  it('should test be denied when URL is in deny list', async () => {
    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue(['*.denied.com']);

    const testInput: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Test JSON feed deny list',
      uri: 'https://example.denied.com/json-feed',
      user_id: ADMIN_USER.id,
      json_mapper_id: 'fake-mapper-id',
      verb: 'GET',
    };
    await expect(testJsonIngestionMapping(testContext, ADMIN_USER, testInput))
      .rejects.toThrow('This URI is not allowed for ingestion.');
  });

  it('should refuse updating URI to a denied value via editIngestionJson', async () => {
    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue([]);
    editFeed = await addIngestionJson(testContext, ADMIN_USER, {
      authentication_type: IngestionAuthType.None,
      name: 'Test JSON feed edit deny list',
      uri: 'https://allowed.example.com/feed',
      user_id: ADMIN_USER.id,
      json_mapper_id: 'fake-mapper-id',
      verb: 'GET',
    }) as unknown as BasicStoreEntityIngestionJson;

    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue(['*.blocked-example.net']);
    await expect(editIngestionJson(testContext, ADMIN_USER, editFeed.id, {
      authentication_type: IngestionAuthType.None,
      name: 'Test JSON feed edit deny list',
      uri: 'https://sub.blocked-example.net/feed',
      user_id: ADMIN_USER.id,
      json_mapper_id: 'fake-mapper-id',
      verb: 'GET',
    })).rejects.toThrow('This URI is not allowed for ingestion.');
  });
});

describe('Ingestion Json domain - mapper configuration', async () => {
  let mapperId: string;

  afterAll(async () => {
    if (mapperId) {
      await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
    }
  });

  const representations = representationsFormulaMatrix.map((rep) => ({
    ...rep,
    identifier: '$.id',
    attributes: rep.attributes.filter((attribute) => attribute.mode !== 'complex'),
  }));

  const name = 'STIX Bundle Mapper';
  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, { name, representations: JSON.stringify(representations) });
    mapperId = mapper.id;
  });

  it('rejects complex configurations on creation and replacement', async () => {
    const value = JSON.stringify(representationsFormulaMatrix);
    await expect(createJsonMapper(testContext, ADMIN_USER, { name, representations: value })).rejects.toThrow('Complex JSON mapper attributes');
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [value] }]))
      .rejects.toThrow('Complex JSON mapper attributes');
    await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'name', value: ['Updated STIX Bundle Mapper'] }]))
      .resolves.toMatchObject({ name: 'Updated STIX Bundle Mapper' });
  });

  it('preserves a stored legacy mapper when the editor submits only supported fields', async () => {
    const stored = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    const legacy = { ...stored, representations: JSON.stringify(representationsFormulaMatrix) };
    const load = vi.spyOn(loader, 'storeLoadById').mockResolvedValueOnce(legacy);
    const update = vi.spyOn(middleware, 'updateAttribute');
    try {
      await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [JSON.stringify(representations)] }]))
        .rejects.toThrow('Complex JSON mapper attributes');
      expect(load).toHaveBeenCalledTimes(1);
      expect(update).not.toHaveBeenCalled();
    } finally {
      load.mockRestore();
      update.mockRestore();
    }
    const exported = JSON.parse(await jsonMapperDomain.jsonMapperExport(testContext, ADMIN_USER, legacy));
    expect(exported.configuration.representations).toEqual(representationsFormulaMatrix);
  });

  it('allows repairing a stored mapper with an invalid formula once formulas are enabled', async () => {
    enableJsonMapperFormulas();
    const stored = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    const invalid = representations.map((rep) => ({ ...rep, attributes: [{ key: 'name', mode: 'complex', complex_path: { formula: '1; 2' } }] }));
    const broken = { ...stored, representations: JSON.stringify(invalid) };
    const load = vi.spyOn(loader, 'storeLoadById').mockResolvedValueOnce(broken);
    try {
      await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [JSON.stringify(invalid)] }]))
        .rejects.toThrow('single expression');
      expect(load).not.toHaveBeenCalled();
      await expect(fieldPatchJsonMapper(testContext, ADMIN_USER, mapperId, [{ key: 'representations', value: [JSON.stringify(representations)] }]))
        .resolves.toMatchObject({ id: mapperId });
      expect(load).toHaveBeenCalled();
    } finally {
      load.mockRestore();
    }
  });

  it('previews simple attributes and references from the converted STIX bundle mapper', async () => {
    const configuration = JSON.stringify({ name, representations });
    const fileUpload = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(stixBundleDataFormulaMatrix)),
      filename: 'stix-bundle.json',
      mimeType: 'application/json',
    });
    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);
    expect(result).toMatchObject({ nbEntities: 4, nbRelationships: 0 });
    const objects = JSON.parse(result.objects);
    const organization = objects.find((object: { type: string }) => object.type === 'identity');
    expect(organization.name).toBe('AlienVault');
    expect(objects).toEqual(expect.arrayContaining([
      expect.objectContaining({ type: 'tool', name: '7-Zip', description: '7-Zip is a free and open-source file archiver.', created_by_ref: organization.id }),
      expect.objectContaining({ type: 'tool', name: '3proxy' }),
      expect.objectContaining({ type: 'tool', name: '16Shop' }),
    ]));
  });

  it('refuses formulas on import and test', async () => {
    const configuration = { name: 'Regexp Formula Mapper', representations: representationsRegExpr, variables: [] };
    await expect(createJsonMapperFromConfiguration(testContext, ADMIN_USER, configuration)).rejects.toThrow('Complex JSON mapper attributes');
    const createReadStream = vi.fn(() => Readable.from(Buffer.from(regexpTestData)));
    const fileUpload = Promise.resolve({
      createReadStream,
      filename: 'regexp-test.json',
      mimeType: 'application/json',
    });
    await expect(jsonMapperTest(testContext, ADMIN_USER, JSON.stringify(configuration), fileUpload)).rejects.toThrow('Complex JSON mapper attributes');
    await expect(jsonMapperTest(testContext, ADMIN_USER, 'invalid', fileUpload)).rejects.toThrow('Could not parse JSON mapper configuration');
    expect(createReadStream).not.toHaveBeenCalled();
  });

  it('should parse STIX bundle data using jsonMapperTest with formulas', async () => {
    enableJsonMapperFormulas();
    const configuration = JSON.stringify({
      name: 'STIX Bundle Formula Mapper',
      representations: representationsFormulaMatrix,
    });

    const fileUpload: Promise<FileUploadData> = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(stixBundleDataFormulaMatrix)),
      filename: 'stix-bundle.json',
      mimeType: 'application/json',
    });

    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);

    expect(result).toBeDefined();
    expect(result.nbEntities).toBeGreaterThan(0);
    // 1 organization + 3 tools = 4 entities
    expect(result.nbEntities).toBe(4);
    expect(result.nbRelationships).toBe(0);

    const parsedObjects = JSON.parse(result.objects);

    // Verify formula-generated description on organization
    const orgObject = parsedObjects.find((o: any) => o.name === 'AlienVault');
    expect(orgObject).toBeDefined();
    expect(orgObject.description).toBe('Organization: AlienVault (reliability: C - Fairly reliable)');
    // Verify tools are parsed
    const tools = parsedObjects.filter((o: any) => o.type === 'tool');
    const toolNames = tools.map((o: any) => o.name);
    expect(toolNames).toContain('7-Zip');
    expect(toolNames).toContain('3proxy');
    expect(toolNames).toContain('16Shop');
    expect(tools.find((o: any) => o.name === '7-Zip')?.confidence).toBe(100);
    expect(tools.find((o: any) => o.name === '3proxy')?.confidence).toBe(75);
    expect(tools.find((o: any) => o.name === '16Shop')?.confidence).toBe(56);
  });

  it('should parse data using jsonMapperTest with extractWithRegexp formula', async () => {
    enableJsonMapperFormulas();
    await validateJsonMapper(testContext, ADMIN_USER, parseJsonMapper({ representations: representationsRegExpr }));
    const configuration = JSON.stringify({
      name: 'Regexp Formula Mapper',
      representations: representationsRegExpr,
    });

    const fileUpload: Promise<FileUploadData> = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(regexpTestData)),
      filename: 'regexp-test.json',
      mimeType: 'application/json',
    });

    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);

    expect(result).toBeDefined();
    expect(result.nbEntities).toBe(4);
    expect(result.nbRelationships).toBe(0);

    const parsedObjects = JSON.parse(result.objects);
    // Verify extractWithRegexp extracted the name before " - TXXX"
    // "CobaltStrike - T1059" -> group 1 = "CobaltStrike"
    const cobalt = parsedObjects.find((o: any) => o.name === 'CobaltStrike');
    expect(cobalt).toBeDefined();

    // "Mimikatz - S0002" -> group 1 = "Mimikatz"
    const mimi = parsedObjects.find((o: any) => o.name === 'Mimikatz');
    expect(mimi).toBeDefined();

    // "Sliver" has no " - XXXX" suffix, so extractWithRegexp returns original value
    const sliver = parsedObjects.find((o: any) => o.name === 'Sliver');
    expect(sliver).toBeDefined();

    // Verify extractWithRegexp extracted reference IDs from descriptions
    // "Reference: REF-2024-CS-001" -> group 1 = "REF-2024-CS-001"
    expect(cobalt.description).toBe('REF-2024-CS-001');

    // "Reference: REF-2023-MK-042" -> group 1 = "REF-2023-MK-042"
    expect(mimi.description).toBe('REF-2023-MK-042');

    // "No reference available." -> no match, returns original description
    expect(sliver.description).toBe('Open-source adversary emulation framework. No reference available.');
  });

  it('should map only the first 50 records in jsonMapperTest when input contains more records', async () => {
    const representations = [{
      id: 'tool-representation-limit-50',
      type: JsonMapperRepresentationType.Entity,
      target: {
        entity_type: ENTITY_TYPE_TOOL,
        path: '$.objects[?(@.type == "tool")]',
      },
      attributes: [{
        mode: 'simple',
        key: 'name',
        attr_path: { path: '$.name' },
      }],
    }];

    const toolObjects = Array.from({ length: 60 }, (_, index) => ({
      type: 'tool',
      name: `tool-${index + 1}`,
    }));

    const configuration = JSON.stringify({
      name: 'Mapper test limit to 50',
      representations,
    });

    const fileUpload: Promise<FileUploadData> = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(JSON.stringify({ objects: toolObjects }))),
      filename: 'limit-50-test.json',
      mimeType: 'application/json',
    });

    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);
    const parsedObjects = JSON.parse(result.objects);

    expect(toolObjects.length).toBeGreaterThan(50);
    expect(parsedObjects).toHaveLength(50);
    expect(result.nbEntities).toBe(50);
    expect(result.nbRelationships).toBe(0);
    expect(parsedObjects[0].name).toBe('tool-1');
    expect(parsedObjects[49].name).toBe('tool-50');
    expect(parsedObjects.some((o: any) => o.name === 'tool-51')).toBe(false);
  });

  it('should map every representation, relationships included, of the first records in jsonMapperTest (#16045)', async () => {
    const recordsPath = '$.objects[*]';
    const representations = [
      {
        id: 'malware-representation',
        type: JsonMapperRepresentationType.Entity,
        target: { entity_type: ENTITY_TYPE_MALWARE, path: recordsPath },
        identifier: '$.malware',
        attributes: [{ mode: 'simple', key: 'name', attr_path: { path: '$.malware' } }],
      },
      {
        id: 'tool-representation',
        type: JsonMapperRepresentationType.Entity,
        target: { entity_type: ENTITY_TYPE_TOOL, path: recordsPath },
        identifier: '$.tool',
        attributes: [{ mode: 'simple', key: 'name', attr_path: { path: '$.tool' } }],
      },
      {
        id: 'malware-uses-tool',
        type: JsonMapperRepresentationType.Relationship,
        target: { entity_type: 'uses', path: recordsPath },
        attributes: [
          { mode: 'base', key: 'from', based_on: { identifier: '$.malware', representations: ['malware-representation'] } },
          { mode: 'base', key: 'to', based_on: { identifier: '$.tool', representations: ['tool-representation'] } },
        ],
      },
    ];
    const records = Array.from({ length: JSON_MAPPER_TEST_MAX_RECORDS + 10 }, (_, index) => ({
      malware: `malware-${index + 1}`,
      tool: `tool-${index + 1}`,
    }));
    const configuration = JSON.stringify({ name: 'Mapper test with relationships', representations });
    const fileUpload: Promise<FileUploadData> = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(JSON.stringify({ objects: records }))),
      filename: 'relationships-test.json',
      mimeType: 'application/json',
    });

    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);
    const parsedObjects = JSON.parse(result.objects);

    // 2 entities and 1 relationship for each of the first records, none for the records after them
    expect(result.nbEntities).toBe(2 * JSON_MAPPER_TEST_MAX_RECORDS);
    expect(result.nbRelationships).toBe(JSON_MAPPER_TEST_MAX_RECORDS);
    expect(parsedObjects).toHaveLength(3 * JSON_MAPPER_TEST_MAX_RECORDS);
    expect(parsedObjects.some((o: any) => o.name === `malware-${JSON_MAPPER_TEST_MAX_RECORDS + 1}`)).toBe(false);
  });

  it('should bound the relationships of a many-to-many representation in jsonMapperTest', async () => {
    const recordsPath = '$.objects[*]';
    // No identifier on from / to: every record links all the sampled malware to all the sampled tools
    const representations = [
      {
        id: 'malware-representation',
        type: JsonMapperRepresentationType.Entity,
        target: { entity_type: ENTITY_TYPE_MALWARE, path: recordsPath },
        identifier: '$.malware',
        attributes: [{ mode: 'simple', key: 'name', attr_path: { path: '$.malware' } }],
      },
      {
        id: 'tool-representation',
        type: JsonMapperRepresentationType.Entity,
        target: { entity_type: ENTITY_TYPE_TOOL, path: recordsPath },
        identifier: '$.tool',
        attributes: [{ mode: 'simple', key: 'name', attr_path: { path: '$.tool' } }],
      },
      {
        id: 'malware-uses-every-tool',
        type: JsonMapperRepresentationType.Relationship,
        target: { entity_type: 'uses', path: recordsPath },
        attributes: [
          { mode: 'base', key: 'from', based_on: { representations: ['malware-representation'] } },
          { mode: 'base', key: 'to', based_on: { representations: ['tool-representation'] } },
        ],
      },
    ];
    const records = Array.from({ length: JSON_MAPPER_TEST_MAX_RECORDS + 10 }, (_, index) => ({
      malware: `malware-${index + 1}`,
      tool: `tool-${index + 1}`,
    }));
    const configuration = JSON.stringify({ name: 'Mapper test many-to-many', representations });
    const fileUpload: Promise<FileUploadData> = Promise.resolve({
      createReadStream: () => Readable.from(Buffer.from(JSON.stringify({ objects: records }))),
      filename: 'many-to-many-test.json',
      mimeType: 'application/json',
    });

    const result = await jsonMapperTest(testContext, ADMIN_USER, configuration, fileUpload);

    // Without the per-representation cap, the sample would expand to 50 x 50 relationships
    expect(result.nbEntities).toBe(2 * JSON_MAPPER_TEST_MAX_RECORDS);
    expect(result.nbRelationships).toBe(JSON_MAPPER_TEST_MAX_OBJECTS_PER_REPRESENTATION);
  });
});

describe('Ingestion Json domain - pagination with sub-page coverage', async () => {
  let mapperId: string;

  const simpleToolRepresentations = [
    {
      id: 'tool-rep-pagination',
      type: JsonMapperRepresentationType.Entity,
      target: {
        entity_type: ENTITY_TYPE_TOOL,
        path: '$.objects[?(@.type == "tool")]',
      },
      attributes: [
        {
          mode: 'simple',
          key: 'name',
          attr_path: { path: '$.name' },
        },
      ],
    },
  ];

  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, {
      name: 'Pagination Sub-Page Test Mapper',
      representations: JSON.stringify(simpleToolRepresentations),
    });
    mapperId = mapper.id;
  });

  afterAll(async () => {
    if (mapperId) {
      await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
    }
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('fetches records for a stored formula mapper only after opt-in', async () => {
    const mapper = await jsonMapperDomain.findById(testContext, ADMIN_USER, mapperId);
    vi.spyOn(jsonMapperDomain, 'findById').mockResolvedValue({ ...mapper, representations: JSON.stringify(representationsFormulaMatrix) });
    const request = vi.fn().mockResolvedValue({ data: JSON.parse(stixBundleDataFormulaMatrix), headers: {} });
    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue({ request } as never);
    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Feed using a formula mapper',
      uri: 'https://example.com/feed.json',
      json_mapper_id: mapperId,
      verb: 'GET',
      user_id: ADMIN_USER.id,
    };
    await expect(testJsonIngestionMapping(testContext, ADMIN_USER, input)).rejects.toThrow('Complex JSON mapper attributes');
    expect(request).not.toHaveBeenCalled();

    enableJsonMapperFormulas();
    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);
    expect(request).toHaveBeenCalledOnce();
    expect(JSON.parse(result.objects)).toContainEqual(expect.objectContaining({ name: '3proxy', confidence: 75 }));
  });

  it('should follow the next-page URL and combine results from multiple pages', async () => {
    const page1Data = {
      objects: Array.from({ length: 5 }, (_, i) => ({ type: 'tool', name: `tool-page1-${i + 1}` })),
      next_url: 'https://example.com/feed?page=2',
    };
    const page2Data = {
      objects: Array.from({ length: 5 }, (_, i) => ({ type: 'tool', name: `tool-page2-${i + 1}` })),
      // no next_url → pagination stops
    };

    const requestMock = vi.fn()
      .mockResolvedValueOnce({ data: page1Data, headers: {} })
      .mockResolvedValueOnce({ data: page2Data, headers: {} });

    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue({ request: requestMock } as any);

    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Pagination sub-page feed',
      uri: 'https://example.com/feed.json',
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
      pagination_with_sub_page: true,
      pagination_with_sub_page_attribute_path: '$.next_url',
    };

    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);
    const parsedObjects = JSON.parse(result.objects);

    // Both pages were fetched
    expect(requestMock).toHaveBeenCalledTimes(2);
    // 5 tools from page 1 + 5 tools from page 2 = 10 total
    expect(result.nbEntities).toBe(10);
    expect(result.nbRelationships).toBe(0);
    expect(parsedObjects.some((o: any) => o.name === 'tool-page1-1')).toBe(true);
    expect(parsedObjects.some((o: any) => o.name === 'tool-page2-5')).toBe(true);
  });

  it('should stop pagination at 50-object cap even when sub-pages would exceed it', async () => {
    // Page 1: 40 tools + next_url
    const page1Data = {
      objects: Array.from({ length: 40 }, (_, i) => ({ type: 'tool', name: `tool-p1-${i + 1}` })),
      next_url: 'https://example.com/feed?page=2',
    };
    // Page 2: 20 tools (would bring total to 60, but cap is 50)
    const page2Data = {
      objects: Array.from({ length: 20 }, (_, i) => ({ type: 'tool', name: `tool-p2-${i + 1}` })),
    };

    const requestMock = vi.fn()
      .mockResolvedValueOnce({ data: page1Data, headers: {} })
      .mockResolvedValueOnce({ data: page2Data, headers: {} });

    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue({ request: requestMock } as any);

    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'Pagination cap-50 feed',
      uri: 'https://example.com/feed-large.json',
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
      pagination_with_sub_page: true,
      pagination_with_sub_page_attribute_path: '$.next_url',
    };

    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);
    const parsedObjects = JSON.parse(result.objects);

    // Result must be capped at 50 even though page1 (40) + page2 (20) = 60
    expect(parsedObjects.length).toBeLessThanOrEqual(50);
    expect(result.nbEntities).toBeLessThanOrEqual(50);
    // tool-p1-1 is from page 1, must be present
    expect(parsedObjects.some((o: any) => o.name === 'tool-p1-1')).toBe(true);
    // tool-p2-11 would be the 51st object, must NOT be present
    expect(parsedObjects.some((o: any) => o.name === 'tool-p2-11')).toBe(false);
  });
});

describe('Ingestion Json domain - ingestionJsonTester mutation (testJsonIngestionMapping)', async () => {
  let mapperId: string;

  // A minimal tool-only representation used in the limit test below
  const simpleToolRepresentations = [
    {
      id: 'tool-rep',
      type: JsonMapperRepresentationType.Entity,
      target: {
        entity_type: ENTITY_TYPE_TOOL,
        path: '$.objects[?(@.type == "tool")]',
      },
      attributes: [
        {
          mode: 'simple',
          key: 'name',
          attr_path: { path: '$.name' },
        },
      ],
    },
  ];

  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, {
      name: 'IngestionJsonTester Test Mapper',
      representations: JSON.stringify(simpleToolRepresentations),
    });
    mapperId = mapper.id;
  });

  afterAll(async () => {
    if (mapperId) {
      await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
    }
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const buildMockHttpClient = (responseData: unknown) => ({
    request: vi.fn().mockResolvedValue({ data: responseData, headers: {} }),
  });

  it('should testJsonIngestionMapping return parsed entities from the mocked HTTP response', async () => {
    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue(buildMockHttpClient(JSON.parse(stixBundleDataFormulaMatrix)) as any);

    // stixBundleDataFormulaMatrix contains 3 tools (7-Zip, 3proxy, 16Shop) with no orgs matched by the simple mapper
    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'IngestionJsonTester happy-path feed',
      uri: 'https://example.com/feed.json',
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
    };

    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);

    expect(result).toBeDefined();
    // The simple mapper only picks up tools (3 tools in the bundle)
    expect(result.nbEntities).toBe(3);
    expect(result.nbRelationships).toBe(0);

    const parsedObjects = JSON.parse(result.objects);
    expect(parsedObjects.length).toBe(3);
    const names = parsedObjects.map((o: any) => o.name);
    expect(names).toContain('7-Zip');
    expect(names).toContain('3proxy');
    expect(names).toContain('16Shop');
  });

  it('should testJsonIngestionMapping cap results at 50 when the feed returns more than 50 objects', async () => {
    const manyTools = Array.from({ length: 60 }, (_, i) => ({
      type: 'tool',
      name: `tool-${i + 1}`,
    }));

    vi.spyOn(httpClientModule, 'getHttpClient').mockReturnValue(buildMockHttpClient({ objects: manyTools }) as any);

    const input: IngestionJsonAddInput = {
      authentication_type: IngestionAuthType.None,
      name: 'IngestionJsonTester limit-50 feed',
      uri: 'https://example.com/feed-large.json',
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
      body: '',
    };

    const result = await testJsonIngestionMapping(testContext, ADMIN_USER, input);
    const parsedObjects = JSON.parse(result.objects);

    // Feed has 60 tools but the mutation limits execution to 50
    expect(manyTools.length).toBeGreaterThan(50);
    expect(parsedObjects.length).toBeLessThanOrEqual(50);
    expect(result.nbEntities).toBeLessThanOrEqual(50);
    expect(parsedObjects.some((o: any) => o.name === 'tool-51')).toBe(false);
  });
});

describe('Ingestion Json domain - pagination with sub-page coverage', async () => {
  let paginationServer: http.Server;
  let paginationBaseUrl: string;
  let mapperId: string;
  let feed: BasicStoreEntityIngestionJson;

  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, {
      name: 'Pagination test mapper',
      representations: JSON.stringify([{
        id: 'a1b2c3d4-0000-0000-0000-000000000099',
        type: 'entity',
        target: { entity_type: 'Domain-Name', path: '$.items[*]' },
        attributes: [{ mode: 'simple', key: 'value', attr_path: { path: '$.value' } }],
      }]),
    });
    mapperId = mapper.id;

    ({ server: paginationServer, baseUrl: paginationBaseUrl } = await startTestServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ items: [{ value: 'page1.example.com' }], next: 'https://blocked-example.net/page2' }));
    }));

    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue([]);
    feed = await addIngestionJson(testContext, ADMIN_USER, {
      authentication_type: IngestionAuthType.None,
      name: 'Pagination sub-page test',
      uri: `${paginationBaseUrl}/page1`,
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
      pagination_with_sub_page: true,
      pagination_with_sub_page_attribute_path: '$.next',
    }) as unknown as BasicStoreEntityIngestionJson;
  });

  afterAll(async () => {
    if (feed?.id) await deleteIngestionJson(testContext, ADMIN_USER, feed.id);
    if (mapperId) await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
    await stopTestServer(paginationServer);
    vi.restoreAllMocks();
  });

  it('should refuse fetching a sub-page URL that matches the deny list', async () => {
    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue(['blocked-example.net']);
    await expect(executeJsonQuery(testContext, feed))
      .rejects.toThrow('This URI is not allowed for ingestion.');
  });
});

describe('Ingestion Json domain - redirect deny list coverage', async () => {
  let redirectServer: http.Server;
  let redirectBaseUrl: string;
  let mapperId: string;
  let feed: BasicStoreEntityIngestionJson;

  beforeAll(async () => {
    const mapper = await createJsonMapper(testContext, ADMIN_USER, {
      name: 'Redirect test mapper',
      representations: JSON.stringify([{
        id: 'a1b2c3d4-0000-0000-0000-000000000098',
        type: 'entity',
        target: { entity_type: 'Domain-Name', path: '$.items[*]' },
        attributes: [{ mode: 'simple', key: 'value', attr_path: { path: '$.value' } }],
      }]),
    });
    mapperId = mapper.id;

    ({ server: redirectServer, baseUrl: redirectBaseUrl } = await startTestServer((_req, res) => {
      res.writeHead(302, { Location: 'https://blocked-example.net/redirected' });
      res.end();
    }));

    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue([]);
    feed = await addIngestionJson(testContext, ADMIN_USER, {
      authentication_type: IngestionAuthType.None,
      name: 'Redirect deny list test',
      uri: `${redirectBaseUrl}/start`,
      user_id: ADMIN_USER.id,
      json_mapper_id: mapperId,
      verb: 'GET',
    }) as unknown as BasicStoreEntityIngestionJson;
  });

  afterAll(async () => {
    if (feed?.id) await deleteIngestionJson(testContext, ADMIN_USER, feed.id);
    if (mapperId) await deleteJsonMapper(testContext, ADMIN_USER, mapperId);
    await stopTestServer(redirectServer);
    vi.restoreAllMocks();
  });

  it('should refuse following a redirect toward a URL that matches the deny list', async () => {
    vi.spyOn(uriDenyListConfigMock, 'uriDenyList').mockReturnValue(['blocked-example.net']);
    await expect(executeJsonQuery(testContext, feed))
      .rejects.toThrow('This URI is not allowed for ingestion.');
  });
});
