import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addSecurityCoverage, securityCoverageDelete } from '../../../../src/modules/securityCoverage/securityCoverage-domain';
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
