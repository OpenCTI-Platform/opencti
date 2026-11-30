import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import conf, { DECOUPLING_VERSIONS_FEATURE_FLAG, isFeatureEnabled, PLATFORM_VERSION } from '../../../config/conf';
import { logCatalog } from '../catalog-logger';
import { logBoundaryError } from '../../../config/module-logger';
import { APP_MODULE, classifyErrorFault, markReclassified, runWithErrorContext } from '../../../config/error-origin';
import { SYSTEM_USER } from '../../../utils/access';
import type { AuthContext, AuthUser } from '../../../types/user';
import { generateStandardId, idGenFromData } from '../../../schema/identifier';
import { FunctionalError, UnknownError, UnsupportedError } from '../../../config/errors';
import { ENTITY_TYPE_CATALOG_CONTRACT, ENTITY_TYPE_CATALOG } from '../catalog-types';
import {
  type CatalogContractLogoUploadOperation,
  computeCatalogContractLogoUploadOperation,
  listCatalogContractLogos,
  uploadCatalogContractLogoOperation,
} from '../catalog-logo-storage';
import { errorObservabilityField } from '../catalog-domain';
import type {
  BasicStoreEntityCatalogContract,
  BasicStoreEntityCatalog,
  CatalogContractCreation,
  CatalogContractDeletion,
  CatalogContractUpdate,
  CatalogUpsert,
} from '../catalog-types';
import {
  deleteCatalogContracts,
  deleteCatalogs,
  findCatalogContractsByCatalogId,
  findCatalogByCatalogId,
  findCatalogBySourceUri,
  findAllCatalogsExcluding,
  insertCatalogContracts,
  updateCatalogContracts,
  upsertCatalog,
} from '../catalog-repository';
import type { CatalogContractSyncSource, CatalogSyncSource, CatalogSyncSourceConfig } from './catalog-sync-types';
import { type CatalogSyncSourceGatewayOptions, fetchSourceCatalog, fetchSourceCatalogRevisionHint } from './catalog-sync-source-gateway';

const getFiligranCatalogRemoteUri = (): string | undefined => {
  const xtmHubUrl = conf.get('xtm:xtmhub_url');
  if (!isFeatureEnabled(DECOUPLING_VERSIONS_FEATURE_FLAG) || typeof xtmHubUrl !== 'string' || xtmHubUrl.length === 0) {
    return undefined;
  }
  const normalized = xtmHubUrl.endsWith('/') ? xtmHubUrl.slice(0, -1) : xtmHubUrl;
  return `${normalized}/opencti/${encodeURIComponent(PLATFORM_VERSION)}/connector/manifests/latest`;
};

// Part of the catalog revision and of every contract content hash. Bump it when the mapping of the source contracts
// changes, so that an upgrade re-syncs the contracts whose source did not change (2: error_observability)
const CATALOG_SYNC_MAPPING_VERSION = '2';

const computeCatalogRevision = (rawManifest: unknown): string => {
  return createHash('sha256').update(CATALOG_SYNC_MAPPING_VERSION).update(JSON.stringify(rawManifest)).digest('hex');
};

const buildCatalogContractIds = (catalogId: string, contractId: string) => {
  const keyData = { catalog_id: catalogId, contract_id: contractId };
  return {
    internal_id: idGenFromData(ENTITY_TYPE_CATALOG_CONTRACT, keyData),
    standard_id: generateStandardId(ENTITY_TYPE_CATALOG_CONTRACT, keyData),
  };
};

const buildCatalogIds = (catalogId: string) => {
  const keyData = { catalog_id: catalogId };
  return {
    internal_id: idGenFromData(ENTITY_TYPE_CATALOG, keyData),
    standard_id: generateStandardId(ENTITY_TYPE_CATALOG, keyData),
  };
};

export const computeContractContentHash = (contract: CatalogContractSyncSource) => {
  const replacer = (_key: string, value: Record<string, unknown>) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.keys(value).sort().reduce((sorted, k) => {
          sorted[k] = value[k];
          return sorted;
        }, {} as Record<string, unknown>)
      : value;
  return createHash('sha256').update(CATALOG_SYNC_MAPPING_VERSION).update(JSON.stringify(contract, replacer)).digest('hex');
};

const computeCatalogLogosSyncOps = (
  sourceCatalog: CatalogSyncSource,
  currentLogos: Set<string>,
) => {
  const plannedLogos = new Set(currentLogos);
  const sourceCatalogLogosUris = new Map<string, string>();
  const uploadOperations: CatalogContractLogoUploadOperation[] = [];
  for (const sourceContract of sourceCatalog.contracts) {
    const logoOperationResult = computeCatalogContractLogoUploadOperation(sourceContract, plannedLogos);
    if (logoOperationResult.result === 'failed') {
      throw FunctionalError(`Error while preparing logo for contract ${sourceContract.id}`, {
        cause: logoOperationResult.error,
      });
    }
    if (logoOperationResult.result === 'no-logo') {
      continue;
    }
    sourceCatalogLogosUris.set(sourceContract.id, logoOperationResult.logoUri);
    plannedLogos.add(logoOperationResult.filename);
    if (!logoOperationResult.existed) {
      if (!logoOperationResult.operation) {
        throw UnsupportedError(`Missing logo upload operation for contract ${sourceContract.id}`);
      }
      uploadOperations.push(logoOperationResult.operation);
    }
  }
  return {
    sourceCatalogLogosUris,
    uploadOperations,
  };
};

const uploadCatalogContractLogos = async (operations: CatalogContractLogoUploadOperation[]) => {
  for (const operation of operations) {
    const uploadResult = await uploadCatalogContractLogoOperation(operation);
    if (uploadResult.result === 'failed') {
      throw uploadResult.error;
    }
  }
};

const computeCatalogSyncOps = (params: {
  revision: string;
  sourceConfig: CatalogSyncSourceConfig;
  sourceCatalog: CatalogSyncSource;
  sourceCatalogContractsHashes: Map<string, string>;
  sourceCatalogLogosUris: Map<string, string>;
  currentCatalog: BasicStoreEntityCatalog | undefined;
  currentContracts: Map<string, BasicStoreEntityCatalogContract>;
}) => {
  const sourceContractsIds = new Set(params.sourceCatalogContractsHashes.keys());
  const contractsCreations: CatalogContractCreation[] = [];
  const contractsUpdates: CatalogContractUpdate[] = [];
  const contractsDeletions: CatalogContractDeletion[] = [];

  params.sourceCatalog.contracts.forEach((sourceContract) => {
    const sourceContractHash = params.sourceCatalogContractsHashes.get(sourceContract.id)!;
    const currentContract = params.currentContracts.get(sourceContract.id);
    if (!currentContract) {
      const ids = buildCatalogContractIds(params.sourceCatalog.id, sourceContract.id);
      const contractCreation: CatalogContractCreation = {
        ...ids,
        catalog_id: params.sourceCatalog.id,
        contract_id: sourceContract.id,
        content_hash: sourceContractHash,
        title: sourceContract.title,
        slug: sourceContract.slug,
        description: sourceContract.description,
        short_description: sourceContract.short_description,
        logo_uri: params.sourceCatalogLogosUris.get(sourceContract.id) ?? undefined,
        use_cases: [...sourceContract.use_cases],
        verified: sourceContract.verified,
        last_verified_date: sourceContract.last_verified_date ?? undefined,
        playbook_supported: sourceContract.playbook_supported,
        max_confidence_level: sourceContract.max_confidence_level,
        support_version: sourceContract.support_version ?? undefined,
        min_version: sourceContract.min_version ?? undefined,
        max_version: sourceContract.max_version ?? undefined,
        subscription_link: sourceContract.subscription_link ?? undefined,
        source_code: sourceContract.source_code ?? undefined,
        manager_supported: sourceContract.manager_supported,
        contract_version: sourceContract.container_version,
        image: sourceContract.container_image,
        connector_type: sourceContract.container_type,
        config_schema: sourceContract.config_schema,
        license_type: sourceContract.license_type ?? undefined,
        solution_categories: sourceContract.solution_categories,
        contact: sourceContract.contact ?? undefined,
        ...errorObservabilityField(sourceContract.error_observability),
      };
      contractsCreations.push(contractCreation);
      return;
    }
    if (sourceContractHash === currentContract.content_hash) {
      return;
    }
    const ids = buildCatalogContractIds(params.sourceCatalog.id, sourceContract.id);
    const contractUpdate: CatalogContractUpdate = {
      internal_id: currentContract.internal_id ?? currentContract.id,
      standard_id: ids.standard_id,
      catalog_id: params.sourceCatalog.id,
      contract_id: sourceContract.id,
      content_hash: sourceContractHash,
      title: sourceContract.title,
      slug: sourceContract.slug,
      description: sourceContract.description,
      short_description: sourceContract.short_description,
      logo_uri: params.sourceCatalogLogosUris.get(sourceContract.id) ?? null,
      use_cases: [...sourceContract.use_cases],
      verified: sourceContract.verified,
      last_verified_date: sourceContract.last_verified_date,
      playbook_supported: sourceContract.playbook_supported,
      max_confidence_level: sourceContract.max_confidence_level,
      support_version: sourceContract.support_version,
      min_version: sourceContract.min_version ?? null,
      max_version: sourceContract.max_version ?? null,
      subscription_link: sourceContract.subscription_link,
      manager_supported: sourceContract.manager_supported,
      contract_version: sourceContract.container_version,
      image: sourceContract.container_image,
      connector_type: sourceContract.container_type,
      config_schema: sourceContract.config_schema,
      solution_categories: sourceContract.solution_categories,
      source_code: sourceContract.source_code,
      license_type: sourceContract.license_type,
      contact: sourceContract.contact,
      // The whole document is indexed again: leaving the key out removes a value the source no longer declares
      ...errorObservabilityField(sourceContract.error_observability),
    };
    contractsUpdates.push(contractUpdate);
  });

  params.currentContracts.forEach((currentContract) => {
    if (!sourceContractsIds.has(currentContract.contract_id)) {
      contractsDeletions.push({ idToDelete: currentContract.id });
      return;
    }
  });
  const catalogIds = buildCatalogIds(params.sourceCatalog.id);
  const catalogUpsert: CatalogUpsert = {
    ...catalogIds,
    _index: params.currentCatalog?._index,
    revision: params.revision,
    source_uri: params.sourceConfig.uri,
    catalog_id: params.sourceCatalog.id,
    name: params.sourceCatalog.name,
    description: params.sourceCatalog.description,
    product_version: params.sourceCatalog.product_version,
    manifest_version: params.sourceCatalog.manifest_version,
    manifest_schema_version: params.sourceCatalog.manifest_schema_version,
  };
  return {
    contractsCreations,
    contractsUpdates,
    contractsDeletions,
    catalogUpsert,
  };
};

const synchronizeCatalog = async (
  context: AuthContext,
  user: AuthUser,
  sourceConfig: CatalogSyncSourceConfig,
  options?: CatalogSyncSourceGatewayOptions,
) => {
  try {
    logCatalog.debug('[OPENCTI-MODULE] Synchronizing catalog', {
      sourceKind: sourceConfig.kind,
      sourceUri: sourceConfig.uri,
    });
    const currentCatalogBySourceUri = sourceConfig.kind === 'remote'
      ? await findCatalogBySourceUri(context, user, sourceConfig.uri)
      : undefined;
    const remoteRevisionHint = sourceConfig.kind === 'remote'
      ? await fetchSourceCatalogRevisionHint(sourceConfig, options)
      : undefined;
    if (sourceConfig.kind === 'remote' && currentCatalogBySourceUri?.revision) {
      if (remoteRevisionHint && remoteRevisionHint === currentCatalogBySourceUri.revision) {
        logCatalog.info('[OPENCTI-MODULE] Catalog manager manifest unchanged (remote ETag match)', {
          sourceKind: sourceConfig.kind,
          catalogId: currentCatalogBySourceUri.catalog_id,
          revision: remoteRevisionHint,
        });
        return {
          synced: false,
          catalogId: currentCatalogBySourceUri.catalog_id,
        } as const;
      }
    }
    // Fetch source catalog
    const sourceCatalog = await fetchSourceCatalog(sourceConfig, options);
    // Find existing persisted data in the database corresponding to the catalog id
    const currentCatalog = await findCatalogByCatalogId(context, user, sourceCatalog.id);
    const currentRevision = currentCatalog?.revision;
    if (currentCatalog) {
      logCatalog.debug('[OPENCTI-MODULE] Found existing persisted catalog', {
        sourceKind: sourceConfig.kind,
        catalogId: currentCatalog.catalog_id,
        revision: currentRevision,
      });
    } else {
      logCatalog.info('[OPENCTI-MODULE] New catalog source', {
        executionContext: context.source,
        sourceKind: sourceConfig.kind,
      });
    }
    if (currentCatalogBySourceUri && currentCatalogBySourceUri.catalog_id !== sourceCatalog.id) {
      logCatalog.warn('[OPENCTI-MODULE] Same catalog source with different ID', {
        sourceKind: sourceConfig.kind,
        knownId: currentCatalogBySourceUri.catalog_id,
        newId: sourceCatalog.id,
      });
    }
    // Compute revision and compare with persisted, return early if equal.
    const revision = remoteRevisionHint ?? computeCatalogRevision(sourceCatalog);
    if (currentRevision && revision === currentRevision) {
      logCatalog.info('[OPENCTI-MODULE] Catalog manager manifest unchanged (revision match)', {
        sourceKind: sourceConfig.kind,
        catalogId: sourceCatalog.id,
        revision,
      });
      return {
        synced: false,
        catalogId: sourceCatalog.id,
      } as const;
    }
    // Fetch all current contracts, logos & compute sync diff
    const currentContracts = currentCatalog
      ? await findCatalogContractsByCatalogId(context, user, currentCatalog.catalog_id)
      : new Map<string, BasicStoreEntityCatalogContract>();
    const currentLogos = await listCatalogContractLogos();
    const logoSyncOps = computeCatalogLogosSyncOps(sourceCatalog, currentLogos);
    const sourceCatalogContractsHashes = sourceCatalog.contracts.reduce((hashesMap, contract) => {
      hashesMap.set(contract.id, computeContractContentHash(contract));
      return hashesMap;
    }, new Map<string, string>());
    const catalogSyncDiff = computeCatalogSyncOps({
      revision,
      sourceConfig,
      sourceCatalog,
      sourceCatalogContractsHashes,
      sourceCatalogLogosUris: logoSyncOps.sourceCatalogLogosUris,
      currentCatalog,
      currentContracts,
    });
    // Persist refreshed catalog, contracts & logos
    // Something's fishy if this occurs too frequently.
    logCatalog.warn('[OPENCTI-MODULE] Persisting catalog & contracts', {
      catalogId: sourceCatalog.id,
      contractsCreationsCount: catalogSyncDiff.contractsCreations.length,
      contractsUpdatesCount: catalogSyncDiff.contractsUpdates.length,
      contractsDeletionsCount: catalogSyncDiff.contractsDeletions.length,
    });
    // These writes are not atomic and the boundary below only knows the source: a failure says which
    // catalog, revision and step it stopped at, to tell a partially persisted catalog from an untouched one.
    const persistStep = (step: string, count: number, write: () => Promise<unknown>) => {
      return runWithErrorContext({ catalogId: sourceCatalog.id, revision, step, count }, write);
    };
    await persistStep('upload_logos', logoSyncOps.uploadOperations.length, () => uploadCatalogContractLogos(logoSyncOps.uploadOperations));
    await persistStep('insert_contracts', catalogSyncDiff.contractsCreations.length, () => insertCatalogContracts(context, user, catalogSyncDiff.contractsCreations));
    if (catalogSyncDiff.contractsUpdates.length > 0) {
      // Usually there would be no updates of catalog contracts given a change
      // would be treated in a new version. This could be the result of a previous
      // failure being compensated or an issue in the release process.
      // Something's fishy if this occurs too frequently.
      logCatalog.warn('[OPENCTI-MODULE] Catalog contracts updates', {
        catalogId: sourceCatalog.id,
        count: catalogSyncDiff.contractsUpdates.length,
      });
      await persistStep('update_contracts', catalogSyncDiff.contractsUpdates.length, () => updateCatalogContracts(context, user, catalogSyncDiff.contractsUpdates));
    }
    await persistStep('delete_contracts', catalogSyncDiff.contractsDeletions.length, () => deleteCatalogContracts(context, user, catalogSyncDiff.contractsDeletions));
    await persistStep('upsert_catalog', 1, () => upsertCatalog(context, user, catalogSyncDiff.catalogUpsert));
    const isNotNil = (str: string | null | undefined): str is string => Boolean(str);
    let usedLogos = catalogSyncDiff.contractsCreations.map(({ logo_uri }) => logo_uri).filter(isNotNil);
    usedLogos = usedLogos.concat(catalogSyncDiff.contractsUpdates.map(({ logo_uri }) => logo_uri).filter(isNotNil));
    return {
      synced: true as const,
      catalogId: sourceCatalog.id,
      usedLogos: new Set(usedLogos),
    };
  } catch (exception) {
    // The embedded manifest ships in our build: when the sync rejects it, the bug is ours, not the input's.
    const error = sourceConfig.kind === 'embedded' && classifyErrorFault(exception) === 'input'
      ? markReclassified(UnknownError('Embedded catalog manifest rejected', { cause: exception }))
      : exception;
    // The other sources are still synchronized: this catch is the boundary of one source.
    logBoundaryError('[OPENCTI-MODULE] Error while syncing catalog', error, {
      entryModule: APP_MODULE.CATALOG,
      sourceKind: sourceConfig.kind,
      sourceUri: sourceConfig.uri,
    });
    return { synced: false, error: true } as const;
  }
};

const EMBEDDED_CATALOG_SYNC_SOURCE: CatalogSyncSourceConfig = { kind: 'embedded', uri: 'embedded' } as const;

const parseCustomCatalogEndpointUri = (uri: string): CatalogSyncSourceConfig => {
  if (uri.startsWith('http://') || uri.startsWith('https://')) {
    return { kind: 'remote', uri };
  }
  if (uri.startsWith('file://')) {
    const filepath = fileURLToPath(uri);
    return {
      kind: 'local',
      filepath,
      uri,
    };
  }
  throw UnsupportedError('Unsupported custom catalog endpoint URI protocol', {
    uri,
    supportedProtocols: ['file://', 'http://', 'https://'],
  });
};

const initSyncSources = () => {
  // Build catalog sources configs from env vars/app settings
  const sources: CatalogSyncSourceConfig[] = [];
  if (isFeatureEnabled(DECOUPLING_VERSIONS_FEATURE_FLAG)) {
    const customCatalogRefreshEndpointUri = conf.get('catalog_manager:custom_catalog_refresh_endpoint_uri');
    if (typeof customCatalogRefreshEndpointUri === 'string' && customCatalogRefreshEndpointUri.length > 0) {
      // Custom decoupling source overrides XTM hub source when configured.
      sources.push(parseCustomCatalogEndpointUri(customCatalogRefreshEndpointUri));
    } else {
      const decouplingRemoteUri = getFiligranCatalogRemoteUri();
      if (decouplingRemoteUri) {
        sources.push({ kind: 'remote', uri: decouplingRemoteUri });
      } else {
        sources.push(EMBEDDED_CATALOG_SYNC_SOURCE);
      }
    }
  } else {
    sources.push(EMBEDDED_CATALOG_SYNC_SOURCE);
  }
  // We will consider removing the support for these CUSTOM_CATALOGS
  // as it historically only supported local files and wasn't explicitly
  // documented.
  const CUSTOM_CATALOGS: string[] = conf.get('app:custom_catalogs') ?? [];
  if (CUSTOM_CATALOGS) {
    sources.push(...CUSTOM_CATALOGS.map((customCatalog) => {
      if (customCatalog.startsWith('http://') || customCatalog.startsWith('https://')) {
        return {
          kind: 'remote' as const,
          uri: customCatalog,
        };
      }
      return {
        kind: 'local' as const,
        filepath: customCatalog,
        uri: pathToFileURL(customCatalog).toString(),
      };
    }));
  }
  return sources.filter((source, idx, all) => all.findIndex((candidate) => candidate.uri === source.uri) === idx);
};

const cleanupObsoleteCatalogs = async (context: AuthContext, syncedCatalogs: string[]) => {
  const obsoleteCatalogs = await findAllCatalogsExcluding(context, SYSTEM_USER, syncedCatalogs);
  if (obsoleteCatalogs.length) {
    // The app config changed resulting in a catalog not being synced anymore
    logCatalog.warn('[OPENCTI-MODULE] Deleting obsolete catalogs', {
      deletedCatalogIds: obsoleteCatalogs.map((catalog) => catalog.catalog_id),
    });
    await deleteCatalogs(context, obsoleteCatalogs);
  }
};

export const synchronizeCatalogs = async (
  context: AuthContext,
  user: AuthUser,
  options?: CatalogSyncSourceGatewayOptions,
) => {
  const sources = initSyncSources();
  const filigranCatalogRemoteUri = getFiligranCatalogRemoteUri();
  logCatalog.debug('[OPENCTI-MODULE] Synchronizing catalogs', {
    executionContext: context.source,
    count: sources.length,
    filigranCatalogRemoteUri,
  });
  const syncedCatalogs: string[] = [];
  // Sync catalogs from sources
  for (const source of sources) {
    let result = await synchronizeCatalog(context, user, source, options);
    if (source.kind === 'remote' && result.error && filigranCatalogRemoteUri && source.uri === filigranCatalogRemoteUri) {
      const alreadyPersistedRemoteCatalog = await findCatalogBySourceUri(context, user, source.uri);
      if (!alreadyPersistedRemoteCatalog) {
        // Fallback taken: the failure itself is already logged with its fault.
        logCatalog.warn('[OPENCTI-MODULE] Remote catalog source failed before first successful persistence, falling back to embedded source', {
          sourceKind: source.kind,
          sourceUri: source.uri,
        });
        result = await synchronizeCatalog(context, user, EMBEDDED_CATALOG_SYNC_SOURCE, options);
      }
    }
    if (!result.error) {
      syncedCatalogs.push(result.catalogId);
    }
  };
  const isSyncComplete = syncedCatalogs.length === sources.length;
  // Cleanup obsolete catalogs only if no sync failed
  if (isSyncComplete) {
    await cleanupObsoleteCatalogs(context, syncedCatalogs);
  }
  return {
    synchronizedCatalogIds: syncedCatalogs,
    // Embedded catalogs only change with the platform version: once every source is embedded
    // and synchronized, the next synchronizations would change nothing until the platform restarts.
    isEmbeddedOnlySyncComplete: isSyncComplete && sources.every((source) => source.kind === 'embedded'),
  };
};
