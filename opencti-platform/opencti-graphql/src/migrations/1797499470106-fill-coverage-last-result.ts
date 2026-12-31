import { logMigration } from '../config/conf';
import { elUpdateByQueryForMigration } from '../database/engine';
import { fullEntitiesList } from '../database/middleware-loader';
import { READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../database/utils';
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
  // 1. has-covered relationships
  await elUpdateByQueryForMigration(`${message} > has-covered`, READ_INDEX_STIX_CORE_RELATIONSHIPS, {
    query: withoutLastResult(RELATION_HAS_COVERED),
    script: { lang: 'painless', source: 'ctx._source.coverage_last_result = ctx._source.start_time;' },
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
