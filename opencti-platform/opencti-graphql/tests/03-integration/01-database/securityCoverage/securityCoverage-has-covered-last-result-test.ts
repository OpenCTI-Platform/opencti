import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addSecurityCoverage, listSecurityCoverageResults, securityCoverageDelete } from '../../../../src/modules/securityCoverage/securityCoverage-domain';
import { addSecurityCoverageResult } from '../../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-domain';
import { ENTITY_TYPE_SECURITY_COVERAGE } from '../../../../src/modules/securityCoverage/securityCoverage-types';
import { addStixCoreRelationship } from '../../../../src/domain/stixCoreRelationship';
import { addAttackPattern } from '../../../../src/domain/attackPattern';
import { addReport, reportDeleteWithElements } from '../../../../src/domain/report';
import { stixDomainObjectDelete } from '../../../../src/domain/stixDomainObject';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../../src/schema/general';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../../src/schema/stixDomainObject';
import { RELATION_HAS_COVERED } from '../../../../src/schema/stixCoreRelationship';
import type { BasicStoreEntity, BasicStoreRelation, StoreEntityReport } from '../../../../src/types/store';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';

const coverageInformation = [{ coverage_name: 'detection', coverage_score: 50 }];

// Each has-covered has its own last result date: the date of the latest test of the tested entity (#20949).
describe('Security coverage: coverage_last_result of has-covered relationships', () => {
  const adminContext = { ...testContext, user: ADMIN_USER };
  let report: StoreEntityReport;
  let securityCoverageId: string;
  let resultId: string;
  const attackPatternIds: string[] = [];

  const loadRelation = (id: string) => storeLoadById<BasicStoreRelation>(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_RELATIONSHIP);
  const newAttackPattern = async (name: string) => {
    const attackPattern = await addAttackPattern(testContext, ADMIN_USER, { name });
    attackPatternIds.push(attackPattern.id);
    return attackPattern.id;
  };
  // OpenAEV sends its has-covered relationships from the security coverage, with the simulation date as start_time
  const sendAsOpenAEV = async (toId: string, startTime?: string) => {
    const coverage = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, securityCoverageId, ENTITY_TYPE_SECURITY_COVERAGE);
    return addStixCoreRelationship(testContext, ADMIN_USER, {
      fromId: coverage.standard_id,
      toId,
      relationship_type: RELATION_HAS_COVERED,
      coverage_information: coverageInformation,
      ...(startTime ? { start_time: startTime } : {}),
    });
  };

  beforeAll(async () => {
    report = await addReport(testContext, ADMIN_USER, { name: 'Report for has-covered last result tests', published: '2026-12-17T10:00:00.000Z' });
    const securityCoverage = await addSecurityCoverage(adminContext, ADMIN_USER, { name: 'sc has-covered last result', objectCovered: report.standard_id, auto_enrichment_disable: true });
    securityCoverageId = securityCoverage.id;
    const result = await addSecurityCoverageResult(adminContext, ADMIN_USER, { name: 'OAEV last result', resultOf: securityCoverageId });
    resultId = result.id;
  });

  afterAll(async () => {
    await securityCoverageDelete(testContext, ADMIN_USER, securityCoverageId);
    for (const attackPatternId of attackPatternIds) {
      await stixDomainObjectDelete(testContext, ADMIN_USER, attackPatternId, ENTITY_TYPE_ATTACK_PATTERN);
    }
    await reportDeleteWithElements(testContext, ADMIN_USER, report.standard_id);
  });

  it('should give the current date to a has-covered created by a user without date', async () => {
    const toId = await newAttackPattern('Last result created without date');
    const before = new Date();
    const created = await addStixCoreRelationship(testContext, ADMIN_USER, {
      fromId: resultId,
      toId,
      relationship_type: RELATION_HAS_COVERED,
      coverage_information: coverageInformation,
    });
    const after = new Date();
    const relation = await loadRelation(created.id);
    const lastResult = new Date(relation.coverage_last_result as string);
    expect(lastResult.getTime()).toBeGreaterThanOrEqual(before.getTime());
    expect(lastResult.getTime()).toBeLessThanOrEqual(after.getTime());
  });

  it('should keep the date given by a user', async () => {
    const toId = await newAttackPattern('Last result created with date');
    const created = await addStixCoreRelationship(testContext, ADMIN_USER, {
      fromId: resultId,
      toId,
      relationship_type: RELATION_HAS_COVERED,
      coverage_information: coverageInformation,
      coverage_last_result: '2026-10-01T10:00:00.000Z',
    });
    const relation = await loadRelation(created.id);
    expect(relation.coverage_last_result).toEqual('2026-10-01T10:00:00.000Z');
  });

  it('should take the start_time of a has-covered sent by OpenAEV', async () => {
    const toId = await newAttackPattern('Last result sent by OpenAEV');
    const created = await sendAsOpenAEV(toId, '2026-11-23T08:00:00.000Z');
    const relation = await loadRelation(created.id);
    expect(relation.fromId).toEqual(resultId);
    expect(relation.coverage_last_result).toEqual('2026-11-23T08:00:00.000Z');
  });

  // Dates stay within 30 days of the first start_time: beyond, relations_deduplication creates a second relationship
  it('should take the date of each new simulation sent by OpenAEV, and ignore an older one', async () => {
    const toId = await newAttackPattern('Last result of several simulations');
    const created = await sendAsOpenAEV(toId, '2026-11-23T08:00:00.000Z');
    // New simulation, same scores
    const refreshed = await sendAsOpenAEV(toId, '2026-12-10T08:00:00.000Z');
    expect(refreshed.id).toEqual(created.id);
    let relation = await loadRelation(created.id);
    expect(relation.coverage_last_result).toEqual('2026-12-10T08:00:00.000Z');
    expect(relation.start_time).toEqual('2026-11-23T08:00:00.000Z');
    expect(relation.coverage_information).toEqual(coverageInformation);
    // An older simulation processed late
    await sendAsOpenAEV(toId, '2026-11-25T08:00:00.000Z');
    relation = await loadRelation(created.id);
    expect(relation.coverage_last_result).toEqual('2026-12-10T08:00:00.000Z');
  });

  it('should keep the stored date when a has-covered is sent again without date', async () => {
    const toId = await newAttackPattern('Last result kept without date');
    const created = await addStixCoreRelationship(testContext, ADMIN_USER, {
      fromId: resultId,
      toId,
      relationship_type: RELATION_HAS_COVERED,
      coverage_information: coverageInformation,
      coverage_last_result: '2026-12-01T10:00:00.000Z',
    });
    await addStixCoreRelationship(testContext, ADMIN_USER, {
      fromId: resultId,
      toId,
      relationship_type: RELATION_HAS_COVERED,
      coverage_information: [{ coverage_name: 'detection', coverage_score: 60 }],
    });
    const relation = await loadRelation(created.id);
    expect(relation.coverage_information).toEqual([{ coverage_name: 'detection', coverage_score: 60 }]);
    expect(relation.coverage_last_result).toEqual('2026-12-01T10:00:00.000Z');
  });

  it('should take the date of each simulation on the result sent by OpenAEV, even with the same scores', async () => {
    // A security coverage is identified by its covered entity: another report, to keep the coverage of this file
    const otherReport = await addReport(testContext, ADMIN_USER, { name: 'Report for result last result test', published: '2026-12-17T10:00:00.000Z' });
    const sendCoverage = (lastResult: string) => addSecurityCoverage(adminContext, ADMIN_USER, {
      name: 'sc last result of the result',
      objectCovered: otherReport.standard_id,
      auto_enrichment_disable: true,
      external_uri: 'https://oaev.local/scenarios/last-result',
      coverage_information: coverageInformation,
      coverage_last_result: lastResult,
    });
    const coverage = await sendCoverage('2026-11-23T08:00:00.000Z');
    try {
      await sendCoverage('2026-12-10T08:00:00.000Z');
      const results = await listSecurityCoverageResults(testContext, ADMIN_USER, coverage);
      expect(results.length).toEqual(1);
      expect(results[0].coverage_last_result).toEqual('2026-12-10T08:00:00.000Z');
    } finally {
      await securityCoverageDelete(testContext, ADMIN_USER, coverage.id);
      await reportDeleteWithElements(testContext, ADMIN_USER, otherReport.standard_id);
    }
  });

  it('should give the current date to a has-covered sent by OpenAEV without start_time', async () => {
    const toId = await newAttackPattern('Last result sent by OpenAEV without start time');
    const before = new Date();
    const created = await sendAsOpenAEV(toId);
    const after = new Date();
    const relation = await loadRelation(created.id);
    expect(relation.fromId).toEqual(resultId);
    const lastResult = new Date(relation.coverage_last_result as string);
    expect(lastResult.getTime()).toBeGreaterThanOrEqual(before.getTime());
    expect(lastResult.getTime()).toBeLessThanOrEqual(after.getTime());
  });
});
