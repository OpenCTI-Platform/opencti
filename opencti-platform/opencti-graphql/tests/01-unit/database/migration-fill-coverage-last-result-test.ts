import { beforeEach, describe, expect, it, vi } from 'vitest';
import { up } from '../../../src/migrations/1797499470106-fill-coverage-last-result';
import { elUpdateByQueryForMigration } from '../../../src/database/engine';
import { fullEntitiesList } from '../../../src/database/middleware-loader';
import { READ_INDEX_STIX_CORE_RELATIONSHIPS, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import { ENTITY_TYPE_SECURITY_COVERAGE_RESULT } from '../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-types';
import { RELATION_HAS_COVERED } from '../../../src/schema/stixCoreRelationship';

vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, logMigration: { info: vi.fn(), error: vi.fn(), warn: vi.fn(), debug: vi.fn() } };
});
vi.mock('../../../src/utils/access', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, executionContext: vi.fn(() => ({ source: 'migration' })) };
});
vi.mock('../../../src/database/engine', () => ({ elUpdateByQueryForMigration: vi.fn() }));
vi.mock('../../../src/database/middleware-loader', () => ({ fullEntitiesList: vi.fn() }));

const runMigration = () => new Promise<void>((resolve, reject) => {
  up(() => resolve()).catch(reject);
});
const updateCall = (index: number) => {
  const [, readIndex, body] = vi.mocked(elUpdateByQueryForMigration).mock.calls[index];
  return { readIndex, body };
};
// Only the elements without date are updated: the migration can run again
const expectOnlyWithoutDate = (body: any, entityType: string) => {
  expect(body.query.bool.must).toEqual([{ term: { 'entity_type.keyword': entityType } }]);
  expect(body.query.bool.must_not).toEqual([{ exists: { field: 'coverage_last_result' } }]);
};

describe('migration fill-coverage-last-result', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('should do nothing without security coverage result', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([]);
    await runMigration();
    expect(fullEntitiesList).toHaveBeenCalledWith(expect.anything(), expect.anything(), [ENTITY_TYPE_SECURITY_COVERAGE_RESULT]);
    expect(elUpdateByQueryForMigration).not.toHaveBeenCalled();
  });

  it('should give the has-covered the date of their result sent by OpenAEV, then date the results created by a user', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([
      { internal_id: 'result-oaev', coverage_last_result: '2026-11-20T10:00:00.000Z' },
      { internal_id: 'result-manual' },
    ] as any);
    await runMigration();
    expect(elUpdateByQueryForMigration).toHaveBeenCalledTimes(2);

    // 1. has-covered first: the rule relies on the dates of the results before step 2 fills them
    const hasCovered = updateCall(0);
    expect(hasCovered.readIndex).toEqual(READ_INDEX_STIX_CORE_RELATIONSHIPS);
    expectOnlyWithoutDate(hasCovered.body, RELATION_HAS_COVERED);
    expect(hasCovered.body.script.params).toEqual({
      fromRole: `${RELATION_HAS_COVERED}_from`,
      lastResultByResultId: { 'result-oaev': '2026-11-20T10:00:00.000Z' },
    });
    expect(hasCovered.body.script.source).toContain('ctx._source.created_at');

    // 2. results created by a user: their creation date
    const results = updateCall(1);
    expect(results.readIndex).toEqual(READ_INDEX_STIX_DOMAIN_OBJECTS);
    expectOnlyWithoutDate(results.body, ENTITY_TYPE_SECURITY_COVERAGE_RESULT);
    expect(results.body.script.source).toEqual('ctx._source.coverage_last_result = ctx._source.created_at;');
  });

  it('should date every has-covered with its creation date when no result has a date', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([{ internal_id: 'result-manual' }] as any);
    await runMigration();
    expect(updateCall(0).body.script.params.lastResultByResultId).toEqual({});
    expect(elUpdateByQueryForMigration).toHaveBeenCalledTimes(2);
  });
});
