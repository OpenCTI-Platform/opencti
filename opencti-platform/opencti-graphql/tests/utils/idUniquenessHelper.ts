import { elRawSearch, ES_MAX_PAGINATION } from '../../src/database/engine';
import { READ_DATA_INDICES } from '../../src/database/utils';
import { IDS_ATTRIBUTES } from '../../src/domain/attribute-utils';
import { ADMIN_USER, testContext } from './testQuery';

export interface IdDocumentCopy {
  internal_id: string;
  index: string;
  entity_type: string;
}

export interface DuplicatedId {
  id: string;
  copies: IdDocumentCopy[];
}

interface IdsDocumentSource {
  internal_id: string;
  entity_type: string;
  standard_id?: string;
  x_opencti_stix_ids?: string[];
  i_aliases_ids?: string[];
}

interface IdsDocumentHit {
  _index: string;
  _source: IdsDocumentSource;
  sort: unknown[];
}

const MAX_REPORTED_IDS = 50;

const buildScanQuery = (searchAfter: unknown[] | undefined) => ({
  index: READ_DATA_INDICES,
  size: ES_MAX_PAGINATION,
  track_total_hits: false,
  _source: [...IDS_ATTRIBUTES, 'entity_type'],
  body: {
    query: { match_all: {} },
    // internal_id is the ES _id, so (internal_id, _index) is unique and the scan is complete
    sort: [{ 'internal_id.keyword': 'asc' }, { _index: 'asc' }],
    ...(searchAfter ? { search_after: searchAfter } : {}),
  },
});

const documentIds = (source: IdsDocumentSource): Set<string> => {
  const ids = [source.internal_id, source.standard_id, ...(source.x_opencti_stix_ids ?? []), ...(source.i_aliases_ids ?? [])];
  return new Set(ids.filter((id): id is string => typeof id === 'string' && id.length > 0));
};

const indexHit = (copiesById: Map<string, IdDocumentCopy[]>, hit: IdsDocumentHit) => {
  const copy: IdDocumentCopy = { internal_id: hit._source.internal_id, index: hit._index, entity_type: hit._source.entity_type };
  documentIds(hit._source).forEach((id) => {
    const copies = copiesById.get(id);
    if (copies) {
      copies.push(copy);
    } else {
      copiesById.set(id, [copy]);
    }
  });
};

// Scan instead of a terms aggregation: per shard size limits can hide a key present once in each of two indices.
export const findDuplicatedIds = async (): Promise<DuplicatedId[]> => {
  const copiesById = new Map<string, IdDocumentCopy[]>();
  let searchAfter: unknown[] | undefined;
  let hasMore = true;
  while (hasMore) {
    const data = await elRawSearch(testContext, ADMIN_USER, 'ids uniqueness scan', buildScanQuery(searchAfter));
    const hits: IdsDocumentHit[] = data.hits.hits;
    hits.forEach((hit) => indexHit(copiesById, hit));
    hasMore = hits.length === ES_MAX_PAGINATION;
    searchAfter = hits.at(-1)?.sort;
  }
  const duplicated: DuplicatedId[] = [];
  copiesById.forEach((copies, id) => {
    if (copies.length > 1) {
      duplicated.push({ id, copies });
    }
  });
  return duplicated;
};

const formatDuplicatedId = (duplicated: DuplicatedId) => {
  const copies = duplicated.copies.map((copy) => `${copy.entity_type} ${copy.internal_id} in ${copy.index}`);
  return `${duplicated.id} -> ${copies.join(' | ')}`;
};

export const assertIdsUniqueness = async () => {
  const duplicated = await findDuplicatedIds();
  if (duplicated.length > 0) {
    const reported = duplicated.slice(0, MAX_REPORTED_IDS).map(formatDuplicatedId);
    throw new Error(`[IDS UNIQUENESS] ${duplicated.length} id(s) resolve to more than one document:\n${reported.join('\n')}`);
  }
};
