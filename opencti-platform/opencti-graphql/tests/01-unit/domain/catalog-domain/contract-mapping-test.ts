import { describe, expect, it } from 'vitest';
import type { CatalogContract, CatalogContractEntityFields } from '../../../../src/modules/catalog/catalog-types';
import {
  mapContractDtoV0ToContractEntityFields,
  mapContractEntityFieldsToEmbeddedConnectorManagerContract,
  mapContractEntityFieldsToGraphqlCatalogContract,
  orderConfigSchemaProperties,
} from '../../../../src/modules/catalog/catalog-domain';

const buildContractEntityFields = (): CatalogContractEntityFields => ({
  catalog_id: 'catalog-1',
  contract_id: 'ipinfo-1.2.3',
  content_hash: 'hash-1',
  title: 'IPinfo',
  slug: 'ipinfo',
  description: 'desc',
  short_description: 'short',
  logo_uri: '/storage/view/catalog-logos/logo.png',
  use_cases: ['a'],
  verified: true,
  last_verified_date: '2024-01-01',
  playbook_supported: false,
  max_confidence_level: 50,
  support_version: '6.7.0',
  min_version: '6.8.0',
  max_version: '7.5.0',
  subscription_link: null as unknown as string,
  source_code: '',
  manager_supported: true,
  contract_version: '1.2.3',
  image: 'opencti/connector-ipinfo',
  connector_type: 'EXTERNAL_IMPORT',
  config_schema: {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'schema-id',
    type: 'object',
    properties: {
      OPENCTI_URL: { type: 'string' },
      OPENCTI_TOKEN: { type: 'string', format: 'password' },
      USERNAME: { type: 'string' },
    },
    required: ['OPENCTI_URL', 'OPENCTI_TOKEN', 'USERNAME'],
    additionalProperties: false,
  },
  license_type: 'Free',
  solution_categories: [],
  contact: null as unknown as string,
});

describe('catalog contract mappings', () => {
  it('should preserve V0 support_version range when mapping to entity fields', () => {
    const dto: CatalogContract = {
      title: 'IPinfo',
      slug: 'ipinfo',
      description: 'desc',
      short_description: 'short',
      logo: null,
      use_cases: [],
      verified: true,
      last_verified_date: '2024-01-01',
      playbook_supported: false,
      max_confidence_level: 50,
      support_version: '>= 6.7.0',
      subscription_link: null,
      source_code: '',
      manager_supported: true,
      container_version: '1.2.3',
      container_image: 'opencti/connector-ipinfo',
      container_type: 'EXTERNAL_IMPORT',
      config_schema: {
        $schema: 'https://json-schema.org/draft/2020-12/schema',
        $id: 'schema-id',
        type: 'object',
        properties: {},
        required: [],
        additionalProperties: true,
      },
      license_type: null,
      solution_categories: [],
      contact: null,
    };
    const mapped = mapContractDtoV0ToContractEntityFields({
      catalogId: 'catalog-1',
      contractDto: dto,
      contractContentHash: 'hash-1',
      logoUri: null,
    });
    expect(mapped.contract_id).toBe('ipinfo-1.2.3');
    expect(mapped.support_version).toBe('>= 6.7.0');
    expect(mapped.contract_version).toBe('1.2.3');
  });

  it('should strip runtime config vars from GraphQL contract mapping when requested', () => {
    const mapped = mapContractEntityFieldsToGraphqlCatalogContract(buildContractEntityFields(), { excludeRuntimeConfigVars: true });
    expect(mapped.config_schema.properties).toEqual({
      USERNAME: { type: 'string' },
    });
    expect(mapped.config_schema.required).toEqual(['USERNAME']);
    expect(mapped.min_version).toBe('6.8.0');
    expect(mapped.max_version).toBe('7.5.0');
  });

  it('should keep runtime config vars when GraphQL contract mapping does not request stripping', () => {
    const mapped = mapContractEntityFieldsToGraphqlCatalogContract(buildContractEntityFields());
    expect(Object.keys(mapped.config_schema.properties)).toContain('OPENCTI_URL');
    expect(Object.keys(mapped.config_schema.properties)).toContain('OPENCTI_TOKEN');
  });

  it('should normalize malformed config schema when mapping GraphQL contracts', () => {
    const contract = {
      ...buildContractEntityFields(),
      config_schema: {
        type: 'object',
      },
    } as unknown as CatalogContractEntityFields;
    const mapped = mapContractEntityFieldsToGraphqlCatalogContract(contract, { excludeRuntimeConfigVars: true });
    expect(mapped.config_schema).toMatchObject({
      type: 'object',
      properties: {},
      required: [],
      additionalProperties: true,
    });
  });

  it('should sanitize embedded manager contract snapshot to known fields only', () => {
    const raw = {
      ...buildContractEntityFields(),
      _index: 'internal-objects',
      _score: 1,
      entity_type: 'CatalogContract',
    } as unknown as CatalogContractEntityFields;
    const embedded = mapContractEntityFieldsToEmbeddedConnectorManagerContract(raw);
    expect(embedded).toMatchObject({
      catalog_id: 'catalog-1',
      contract_id: 'ipinfo-1.2.3',
      contract_version: '1.2.3',
      image: 'opencti/connector-ipinfo',
      min_version: '6.8.0',
      max_version: '7.5.0',
    });
    expect((embedded as any)._index).toBeUndefined();
    expect((embedded as any)._score).toBeUndefined();
    expect((embedded as any).entity_type).toBeUndefined();
  });

  it('should carry error_observability to the GraphQL contract and the embedded snapshot, null when absent', () => {
    const withKey = { ...buildContractEntityFields(), error_observability: false };
    expect(mapContractEntityFieldsToGraphqlCatalogContract(withKey).error_observability).toBe(false);
    expect(mapContractEntityFieldsToEmbeddedConnectorManagerContract(withKey).error_observability).toBe(false);
    expect(mapContractEntityFieldsToGraphqlCatalogContract(buildContractEntityFields()).error_observability).toBeNull();
    const dto = { ...mapContractEntityFieldsToGraphqlCatalogContract(withKey), logo: null, error_observability: true } as CatalogContract;
    expect(mapContractDtoV0ToContractEntityFields({ catalogId: 'catalog-1', contractDto: dto, contractContentHash: 'hash', logoUri: null }).error_observability).toBe(true);
  });

  // The indexing turns a null or undefined boolean into false: an undeclared key must not be sent at all
  it('should leave error_observability out of the entity fields and the embedded snapshot when undeclared', () => {
    expect(mapContractEntityFieldsToEmbeddedConnectorManagerContract(buildContractEntityFields())).not.toHaveProperty('error_observability');
    const dto = { ...mapContractEntityFieldsToGraphqlCatalogContract(buildContractEntityFields()), logo: null } as CatalogContract;
    expect(dto.error_observability).toBeNull();
    expect(mapContractDtoV0ToContractEntityFields({ catalogId: 'catalog-1', contractDto: dto, contractContentHash: 'hash', logoUri: null })).not.toHaveProperty('error_observability');
  });

  it('should list the order of the options in the embedded manager contract snapshot', () => {
    const embedded = mapContractEntityFieldsToEmbeddedConnectorManagerContract(buildContractEntityFields());
    expect(embedded.config_schema.properties_order).toEqual(['OPENCTI_URL', 'OPENCTI_TOKEN', 'USERNAME']);
  });

  it('should keep the listed order when embedding a snapshot whose options were reordered', () => {
    const contract = buildContractEntityFields();
    contract.config_schema = {
      ...contract.config_schema,
      properties: { USERNAME: { type: 'string' }, OPENCTI_URL: { type: 'string' }, OPENCTI_TOKEN: { type: 'string', format: 'password' } },
      properties_order: ['OPENCTI_URL', 'OPENCTI_TOKEN', 'USERNAME'],
    };
    const embedded = mapContractEntityFieldsToEmbeddedConnectorManagerContract(contract);
    expect(embedded.config_schema.properties_order).toEqual(['OPENCTI_URL', 'OPENCTI_TOKEN', 'USERNAME']);
  });

  it('should give the options of a snapshot back in their listed order, without the list', () => {
    const contract = buildContractEntityFields();
    contract.config_schema = {
      ...contract.config_schema,
      properties: {
        USERNAME: { type: 'string' },
        PASSWORD: { type: 'string', format: 'password' },
        OPENCTI_TOKEN: { type: 'string', format: 'password' },
        API_URL: { type: 'string' },
      },
      properties_order: ['OPENCTI_TOKEN', 'API_URL', 'REMOVED_OPTION', 'USERNAME'],
    };
    const mapped = mapContractEntityFieldsToGraphqlCatalogContract(contract, { excludeRuntimeConfigVars: true });
    // Listed options first, the ones missing from the list last, runtime ones still excluded
    expect(Object.keys(mapped.config_schema.properties)).toEqual(['API_URL', 'USERNAME', 'PASSWORD']);
    expect((mapped.config_schema as any).properties_order).toBeUndefined();
  });

  it('should leave the options of a contract without a listed order as they are', () => {
    const contract = buildContractEntityFields();
    expect(orderConfigSchemaProperties(contract.config_schema)).toBe(contract.config_schema);
    expect(orderConfigSchemaProperties(undefined)).toBeUndefined();
  });
});
