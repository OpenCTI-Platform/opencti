import { logMigration } from '../config/conf';
import { elUpdateByQueryForMigration } from '../database/engine';
import { fullEntitiesList } from '../database/middleware-loader';
import { isNotEmptyField, READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../database/utils';
import { type BasicStoreEntitySecurityCoverageResult, ENTITY_TYPE_SECURITY_COVERAGE_RESULT } from '../modules/securityCoverage/securityCoverageResult/securityCoverageResult-types';
import { RELATION_HAS_COVERED } from '../schema/stixCoreRelationship';
import { executionContext, SYSTEM_USER } from '../utils/access';

const message = '[MIGRATION] Fill the last result date of security coverage results and has-covered relationships';

const withoutLastResult = (entityType: string) => ({
  bool: {
    must: [{ term: { 'entity_type.keyword': entityType } }],
    must_not: [{ exists: { field: 'coverage_last_result' } }],
  },
});

// A has-covered of a result sent by OpenAEV takes the date of its result, the others their own creation date
const HAS_COVERED_SCRIPT = `
  String lastResult = null;
  for (def connection : ctx._source.connections) {
    if (connection.role == params.fromRole) {
      lastResult = params.lastResultByResultId.get(connection.internal_id);
    }
  }
  ctx._source.coverage_last_result = lastResult != null ? lastResult : ctx._source.created_at;
`;

// has-covered relationships now have a coverage_last_result, as security coverage results created by a user (#20949).
// Only the elements without date are updated: the migration can run again.
export const up = async (next: () => void) => {
  logMigration.info(`${message} > started`);
  const context = executionContext('migration');
  const results = await fullEntitiesList<BasicStoreEntitySecurityCoverageResult>(context, SYSTEM_USER, [ENTITY_TYPE_SECURITY_COVERAGE_RESULT]);
  if (results.length === 0) {
    // A has-covered always starts from a result: nothing to fill
    logMigration.info(`${message} > done, no security coverage result`);
    next();
    return;
  }
  // Results sent by OpenAEV have a last result date, read before step 2 fills the others
  const lastResultByResultId = Object.fromEntries(
    results.filter((result) => isNotEmptyField(result.coverage_last_result)).map((result) => [result.internal_id, result.coverage_last_result]),
  );
  logMigration.info(`${message} > ${Object.keys(lastResultByResultId).length} of ${results.length} results have a last result date`);
  // 1. has-covered relationships
  await elUpdateByQueryForMigration(`${message} > has-covered`, READ_INDEX_STIX_CORE_RELATIONSHIPS, {
    query: withoutLastResult(RELATION_HAS_COVERED),
    script: {
      lang: 'painless',
      source: HAS_COVERED_SCRIPT,
      params: { fromRole: `${RELATION_HAS_COVERED}_from`, lastResultByResultId },
    },
  });
  // 2. Results created by a user: their creation date
  await elUpdateByQueryForMigration(`${message} > security coverage results`, READ_INDEX_STIX_DOMAIN_OBJECTS, {
    query: withoutLastResult(ENTITY_TYPE_SECURITY_COVERAGE_RESULT),
    script: { lang: 'painless', source: 'ctx._source.coverage_last_result = ctx._source.created_at;' },
  });
  logMigration.info(`${message} > done`);
  next();
};

export const down = async (next: () => void) => {
  next();
};
