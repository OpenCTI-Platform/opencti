import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const {
  mockFetchSourceCatalog,
  mockFetchSourceCatalogRevisionHint,
  mockFindCatalogBySourceUri,
  mockFindCatalogByCatalogId,
  mockFindCatalogContractsByCatalogId,
  mockFindAllCatalogsExcluding,
  mockInsertCatalogContracts,
  mockUpdateCatalogContracts,
  mockDeleteCatalogContracts,
  mockUpsertCatalog,
  mockDeleteCatalogs,
  mockListCatalogContractLogos,
  mockConfGet,
  featureFlagState,
} = vi.hoisted(() => ({
  mockFetchSourceCatalog: vi.fn(),
  mockFetchSourceCatalogRevisionHint: vi.fn(),
  mockFindCatalogBySourceUri: vi.fn(),
  mockFindCatalogByCatalogId: vi.fn(),
  mockFindCatalogContractsByCatalogId: vi.fn(),
  mockFindAllCatalogsExcluding: vi.fn(),
  mockInsertCatalogContracts: vi.fn(),
  mockUpdateCatalogContracts: vi.fn(),
  mockDeleteCatalogContracts: vi.fn(),
  mockUpsertCatalog: vi.fn(),
  mockDeleteCatalogs: vi.fn(),
  mockListCatalogContractLogos: vi.fn(),
  mockConfGet: vi.fn((key: string): any => {
    if (key === 'redis:ca') return [];
    if (key === 'redis:use_ssl') return false;
    return undefined;
  }),
  featureFlagState: { value: false },
}));

vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return {
    ...actual,
    default: {
      ...actual.default,
      get: mockConfGet,
    },
    isFeatureEnabled: vi.fn(() => featureFlagState.value),
    PLATFORM_VERSION: '7.2.0',
  };
});

vi.mock('../../../../src/utils/access', () => ({
  SYSTEM_USER: { id: 'system-user' },
}));

vi.mock('../../../../src/modules/catalog/sync/catalog-sync-source-gateway', () => ({
  fetchSourceCatalog: mockFetchSourceCatalog,
  fetchSourceCatalogRevisionHint: mockFetchSourceCatalogRevisionHint,
}));

vi.mock('../../../../src/modules/catalog/catalog-repository', () => ({
  findCatalogBySourceUri: mockFindCatalogBySourceUri,
  findCatalogByCatalogId: mockFindCatalogByCatalogId,
  findCatalogContractsByCatalogId: mockFindCatalogContractsByCatalogId,
  findAllCatalogsExcluding: mockFindAllCatalogsExcluding,
  insertCatalogContracts: mockInsertCatalogContracts,
  updateCatalogContracts: mockUpdateCatalogContracts,
  deleteCatalogContracts: mockDeleteCatalogContracts,
  upsertCatalog: mockUpsertCatalog,
  deleteCatalogs: mockDeleteCatalogs,
}));

vi.mock('../../../../src/modules/catalog/catalog-logo-storage', () => ({
  listCatalogContractLogos: mockListCatalogContractLogos,
  computeCatalogContractLogoUploadOperation: vi.fn(() => ({ result: 'no-logo', logoUri: null })),
  uploadCatalogContractLogoOperation: vi.fn(async () => ({ result: 'success' })),
}));

vi.mock('../../../../src/modules/catalog/catalog-logger', () => ({
  logCatalog: {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  },
}));

vi.mock('../../../../src/schema/identifier', () => ({
  idGenFromData: vi.fn((entityType: string, data: Record<string, string>) => `${entityType}-${Object.values(data).join('-')}-internal`),
  generateStandardId: vi.fn((entityType: string, data: Record<string, string>) => `${entityType}-${Object.values(data).join('-')}-standard`),
}));

import { synchronizeCatalogs } from '../../../../src/modules/catalog/sync/catalog-sync-domain';
import { logApp } from '../../../../src/config/conf';
import { FunctionalError } from '../../../../src/config/errors';

const buildSourceCatalog = (id: string) => ({
  id,
  name: `Catalog ${id}`,
  description: 'desc',
  product_version: '7.2.0',
  manifest_version: null,
  manifest_schema_version: '0' as const,
  contracts: [],
});

const buildSourceContract = (slug: string, extra: Record<string, unknown> = {}) => ({
  id: `${slug}-1.0.0`,
  title: slug,
  slug,
  description: 'desc',
  short_description: 'short',
  logo: null,
  use_cases: [],
  verified: true,
  last_verified_date: null,
  playbook_supported: false,
  max_confidence_level: 50,
  support_version: null,
  subscription_link: null,
  source_code: '',
  manager_supported: true,
  container_version: '1.0.0',
  container_image: `opencti/connector-${slug}`,
  container_type: 'EXTERNAL_IMPORT',
  config_schema: { $schema: '', $id: '', type: 'object', properties: {}, required: [], additionalProperties: true },
  license_type: null,
  solution_categories: [],
  contact: null,
  ...extra,
});

// The hashes a platform computed before the mapping version was part of them
const sortKeys = (_key: string, value: unknown) => (value && typeof value === 'object' && !Array.isArray(value)
  ? Object.fromEntries(Object.keys(value).sort().map((k) => [k, (value as Record<string, unknown>)[k]]))
  : value);
const legacyHash = (value: unknown, replacer?: (key: string, value: unknown) => unknown) => createHash('sha256').update(JSON.stringify(value, replacer)).digest('hex');

describe('catalog-sync-domain', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    featureFlagState.value = false;
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'app:custom_catalogs') return [];
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return undefined;
      if (key === 'xtm:xtmhub_url') return undefined;
      return undefined;
    });
    mockFetchSourceCatalogRevisionHint.mockResolvedValue(undefined);
    mockFindCatalogBySourceUri.mockResolvedValue(undefined);
    mockFindCatalogByCatalogId.mockResolvedValue(undefined);
    mockFindCatalogContractsByCatalogId.mockResolvedValue(new Map());
    mockFindAllCatalogsExcluding.mockResolvedValue([]);
    mockListCatalogContractLogos.mockResolvedValue(new Set());
    mockInsertCatalogContracts.mockResolvedValue(undefined);
    mockUpdateCatalogContracts.mockResolvedValue(undefined);
    mockDeleteCatalogContracts.mockResolvedValue(undefined);
    mockUpsertCatalog.mockResolvedValue(undefined);
    mockDeleteCatalogs.mockResolvedValue(undefined);
  });

  it('should use embedded source by default', async () => {
    mockFetchSourceCatalog.mockResolvedValue(buildSourceCatalog('embedded-catalog'));
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(result).toEqual({ synchronizedCatalogIds: ['embedded-catalog'], isEmbeddedOnlySyncComplete: true });
    expect(mockFetchSourceCatalog).toHaveBeenCalledWith({ kind: 'embedded', uri: 'embedded' }, undefined);
    expect(mockFindAllCatalogsExcluding).toHaveBeenCalled();
  });

  it('should include the current physical index in the catalog upsert', async () => {
    const sourceCatalog = buildSourceCatalog('embedded-catalog');
    mockFetchSourceCatalog.mockResolvedValue(sourceCatalog);
    mockFindCatalogByCatalogId.mockResolvedValue({
      catalog_id: sourceCatalog.id,
      revision: 'previous-revision',
      _index: 'opencti_internal_objects-000042',
    });

    await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);

    expect(mockUpsertCatalog).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      expect.objectContaining({
        catalog_id: sourceCatalog.id,
        _index: 'opencti_internal_objects-000042',
      }),
    );
  });

  it('should index error_observability only for the contracts that declare it', async () => {
    const absent = buildSourceContract('absent', { error_observability: null });
    const declaredFalse = buildSourceContract('declared-false', { error_observability: false });
    const updated = buildSourceContract('updated', { error_observability: null });
    mockFetchSourceCatalog.mockResolvedValue({ ...buildSourceCatalog('embedded-catalog'), contracts: [absent, declaredFalse, updated] });
    mockFindCatalogByCatalogId.mockResolvedValue({ catalog_id: 'embedded-catalog', revision: 'previous-revision', _index: 'opencti_internal_objects-000001' });
    mockFindCatalogContractsByCatalogId.mockResolvedValue(new Map([
      ['updated-1.0.0', { id: 'updated-internal', internal_id: 'updated-internal', contract_id: 'updated-1.0.0', content_hash: 'stale-hash', error_observability: true }],
    ]));

    await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);

    const creations = mockInsertCatalogContracts.mock.calls[0][2];
    expect(creations.find((c: any) => c.slug === 'absent')).not.toHaveProperty('error_observability');
    expect(creations.find((c: any) => c.slug === 'declared-false').error_observability).toBe(false);
    // The update indexes the whole document again: leaving the key out drops the value the source no longer declares
    const updates = mockUpdateCatalogContracts.mock.calls[0][2];
    expect(updates[0]).not.toHaveProperty('error_observability');
  });

  it('should re-sync on upgrade the contracts whose source did not change but were stored before error_observability', async () => {
    const declared = buildSourceContract('declared', { error_observability: true });
    const sourceCatalog = { ...buildSourceCatalog('embedded-catalog'), contracts: [declared] };
    mockFetchSourceCatalog.mockResolvedValue(sourceCatalog);
    // Synced by the previous version from the same manifest: same content, but nothing stored for error_observability
    mockFindCatalogByCatalogId.mockResolvedValue({ catalog_id: 'embedded-catalog', revision: legacyHash(sourceCatalog), _index: 'opencti_internal_objects-000001' });
    mockFindCatalogContractsByCatalogId.mockResolvedValue(new Map([
      ['declared-1.0.0', { id: 'declared-internal', internal_id: 'declared-internal', contract_id: 'declared-1.0.0', content_hash: legacyHash(declared, sortKeys) }],
    ]));

    await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);

    const updates = mockUpdateCatalogContracts.mock.calls[0][2];
    expect(updates[0].error_observability).toBe(true);
  });

  it('should include custom sources and deduplicate by uri', async () => {
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return 'https://catalog.example.org/custom.json';
      if (key === 'app:custom_catalogs') return ['https://catalog.example.org/custom.json', '/tmp/custom-catalog.json'];
      if (key === 'xtm:xtmhub_url') return undefined;
      return undefined;
    });
    mockFetchSourceCatalog.mockImplementation(async (source: { uri: string }) => buildSourceCatalog(source.uri));
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    const calledSources = mockFetchSourceCatalog.mock.calls.map((call) => call[0]);
    expect(calledSources).toEqual([
      { kind: 'embedded', uri: 'embedded' },
      { kind: 'remote', uri: 'https://catalog.example.org/custom.json' },
      { kind: 'local', filepath: '/tmp/custom-catalog.json', uri: pathToFileURL('/tmp/custom-catalog.json').toString() },
    ]);
    expect(result).toEqual({ synchronizedCatalogIds: expect.any(Array), isEmbeddedOnlySyncComplete: false });
    expect(result.synchronizedCatalogIds).toHaveLength(3);
  });

  it('should ignore custom catalog manager endpoint when decoupling feature is disabled', async () => {
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return 'https://catalog.example.org/custom.json';
      if (key === 'app:custom_catalogs') return [];
      if (key === 'xtm:xtmhub_url') return 'https://xtm.example.org';
      return undefined;
    });
    mockFetchSourceCatalog.mockResolvedValue(buildSourceCatalog('embedded-catalog'));
    await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(mockFetchSourceCatalog).toHaveBeenCalledTimes(1);
    expect(mockFetchSourceCatalog).toHaveBeenCalledWith({ kind: 'embedded', uri: 'embedded' }, undefined);
  });

  it('should use custom catalog manager endpoint instead of xtm hub source when decoupling feature is enabled', async () => {
    featureFlagState.value = true;
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return 'https://catalog.example.org/custom.json';
      if (key === 'app:custom_catalogs') return [];
      if (key === 'xtm:xtmhub_url') return 'https://xtm.example.org';
      return undefined;
    });
    mockFetchSourceCatalog.mockResolvedValue(buildSourceCatalog('custom-catalog'));
    await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(mockFetchSourceCatalog).toHaveBeenCalledTimes(1);
    expect(mockFetchSourceCatalog).toHaveBeenCalledWith({ kind: 'remote', uri: 'https://catalog.example.org/custom.json' }, undefined);
  });

  it('should fallback to embedded when remote decoupling source fails before first persistence', async () => {
    featureFlagState.value = true;
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'xtm:xtmhub_url') return 'https://xtm.example.org';
      if (key === 'app:custom_catalogs') return [];
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return undefined;
      return undefined;
    });
    mockFetchSourceCatalog.mockImplementation(async (source: { kind: string }) => {
      if (source.kind === 'remote') {
        throw new Error('remote unavailable');
      }
      return buildSourceCatalog('embedded-fallback');
    });
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(result).toEqual({ synchronizedCatalogIds: ['embedded-fallback'], isEmbeddedOnlySyncComplete: false });
    expect(mockFetchSourceCatalog.mock.calls[0][0].kind).toBe('remote');
    expect(mockFetchSourceCatalog.mock.calls[1][0]).toEqual({ kind: 'embedded', uri: 'embedded' });
  });

  it('should skip obsolete catalog cleanup when at least one source sync fails', async () => {
    mockConfGet.mockImplementation((key: string) => {
      if (key === 'redis:ca') return [];
      if (key === 'redis:use_ssl') return false;
      if (key === 'catalog_manager:custom_catalog_refresh_endpoint_uri') return undefined;
      if (key === 'app:custom_catalogs') return ['/tmp/custom-catalog.json'];
      if (key === 'xtm:xtmhub_url') return undefined;
      return undefined;
    });
    mockFetchSourceCatalog.mockImplementation(async (source: { kind: string }) => {
      if (source.kind === 'local') {
        throw new Error('local source failure');
      }
      return buildSourceCatalog('embedded-catalog');
    });
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(result).toEqual({ synchronizedCatalogIds: ['embedded-catalog'], isEmbeddedOnlySyncComplete: false });
    expect(mockFindAllCatalogsExcluding).not.toHaveBeenCalled();
    expect(mockDeleteCatalogs).not.toHaveBeenCalled();
  });

  it('should not report an embedded only sync as complete when the embedded source fails', async () => {
    mockFetchSourceCatalog.mockRejectedValue(new Error('embedded source failure'));
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(result).toEqual({ synchronizedCatalogIds: [], isEmbeddedOnlySyncComplete: false });
  });

  it('should report an embedded only sync as complete when decoupling is enabled without any remote source', async () => {
    featureFlagState.value = true;
    mockFetchSourceCatalog.mockResolvedValue(buildSourceCatalog('embedded-catalog'));
    const result = await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
    expect(result).toEqual({ synchronizedCatalogIds: ['embedded-catalog'], isEmbeddedOnlySyncComplete: true });
  });

  describe('error classification (RFC 0006)', () => {
    const useLocalCustomCatalog = () => {
      mockConfGet.mockImplementation((key: string) => {
        if (key === 'app:custom_catalogs') return ['/tmp/custom-catalog.json'];
        return undefined;
      });
    };

    it('should log a manifest rejected from a custom source as input, at warn', async () => {
      useLocalCustomCatalog();
      const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
      const error = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      mockFetchSourceCatalog.mockImplementation(async (source: { kind: string }) => {
        if (source.kind === 'local') {
          throw FunctionalError('Unsupported catalog schema version');
        }
        return buildSourceCatalog('embedded-catalog');
      });
      await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
      expect(error).not.toHaveBeenCalled();
      expect(warn).toHaveBeenCalledWith('[OPENCTI-MODULE] [catalog] Error while syncing catalog', expect.objectContaining({
        origin: 'input',
        module: 'catalog',
        entry_module: 'catalog',
        sourceKind: 'local',
      }));
      warn.mockRestore();
      error.mockRestore();
    });

    it('should log the embedded manifest rejected as a code fault, at error', async () => {
      const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
      const error = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      mockFetchSourceCatalog.mockRejectedValue(FunctionalError('Contract must define container_image field'));
      await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
      expect(warn).not.toHaveBeenCalled();
      expect(error).toHaveBeenCalledWith('[OPENCTI-MODULE] [catalog] Error while syncing catalog', expect.objectContaining({
        origin: 'code',
        module: 'catalog',
        sourceKind: 'embedded',
      }));
      warn.mockRestore();
      error.mockRestore();
    });

    it('should say which catalog, revision and step a failed write stopped at', async () => {
      const error = vi.spyOn(logApp, 'error').mockImplementation(() => {});
      mockFetchSourceCatalog.mockResolvedValue(buildSourceCatalog('embedded-catalog'));
      mockUpsertCatalog.mockRejectedValue(new TypeError('Cannot read properties of undefined'));
      await synchronizeCatalogs({ source: 'test' } as any, { id: 'user-1' } as any);
      expect(mockInsertCatalogContracts).toHaveBeenCalled();
      expect(error).toHaveBeenCalledWith('[OPENCTI-MODULE] [catalog] Error while syncing catalog', expect.objectContaining({
        origin: 'code',
        error_context: { catalogId: 'embedded-catalog', revision: expect.any(String), step: 'upsert_catalog', count: 1 },
      }));
      error.mockRestore();
    });
  });
});
