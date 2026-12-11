import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addSecurityCoverage, securityCoverageDelete } from '../../../../src/modules/securityCoverage/securityCoverage-domain';
import { addSecurityCoverageResult, editSecurityCoverageResult } from '../../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-domain';
import { ENTITY_TYPE_SECURITY_COVERAGE_RESULT } from '../../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-types';
import { ENTITY_TYPE_SECURITY_COVERAGE } from '../../../../src/modules/securityCoverage/securityCoverage-types';
import { addStixCoreRelationship, stixCoreRelationshipEditField } from '../../../../src/domain/stixCoreRelationship';
import { addAttackPattern } from '../../../../src/domain/attackPattern';
import { addReport, reportDeleteWithElements } from '../../../../src/domain/report';
import { stixDomainObjectDelete } from '../../../../src/domain/stixDomainObject';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../../src/schema/general';
import { ENTITY_TYPE_ATTACK_PATTERN } from '../../../../src/schema/stixDomainObject';
import { RELATION_HAS_COVERED, RELATION_RELATED_TO } from '../../../../src/schema/stixCoreRelationship';
import type { BasicStoreEntity, BasicStoreRelation, StoreEntityReport } from '../../../../src/types/store';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';

const shiftDate = (date: string | Date, minutes: number) => new Date(new Date(date).getTime() + minutes * 60 * 1000).toISOString();

// OpenAEV sends every has-covered of a Security Coverage Result again at each simulation, with the same
// coverage_information when the results did not change. The worker sends a new modified date with it:
// the relationship dates must then be refreshed, so the user sees the latest simulation confirmed it.
describe('Security coverage: has-covered upsert with the same coverage_information', () => {
  const adminContext = { ...testContext, user: ADMIN_USER };
  const coverageInformation = [{ coverage_name: 'detection', coverage_score: 50 }];
  let report: StoreEntityReport;
  let securityCoverageId: string;
  let resultId: string;
  let attackPatternId: string;
  let otherAttackPatternId: string;
  let hasCoveredId: string;

  const loadRelation = (id: string) => storeLoadById<BasicStoreRelation>(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_RELATIONSHIP);
  const upsertHasCovered = (modified?: string) => addStixCoreRelationship(testContext, ADMIN_USER, {
    fromId: resultId,
    toId: attackPatternId,
    relationship_type: RELATION_HAS_COVERED,
    coverage_information: coverageInformation,
    ...(modified ? { modified } : {}),
  });

  beforeAll(async () => {
    report = await addReport(testContext, ADMIN_USER, { name: 'Report for has-covered upsert tests', published: '2026-12-11T10:00:00.000Z' });
    const securityCoverage = await addSecurityCoverage(adminContext, ADMIN_USER, { name: 'sc has-covered upsert', objectCovered: report.standard_id, auto_enrichment_disable: true });
    securityCoverageId = securityCoverage.id;
    const result = await addSecurityCoverageResult(adminContext, ADMIN_USER, { name: 'OAEV upsert', resultOf: securityCoverageId });
    resultId = result.id;
    attackPatternId = (await addAttackPattern(testContext, ADMIN_USER, { name: 'Tested has-covered upsert' })).id;
    otherAttackPatternId = (await addAttackPattern(testContext, ADMIN_USER, { name: 'Related has-covered upsert' })).id;
    hasCoveredId = (await upsertHasCovered()).id;
  });

  afterAll(async () => {
    await securityCoverageDelete(testContext, ADMIN_USER, securityCoverageId);
    await stixDomainObjectDelete(testContext, ADMIN_USER, attackPatternId, ENTITY_TYPE_ATTACK_PATTERN);
    await stixDomainObjectDelete(testContext, ADMIN_USER, otherAttackPatternId, ENTITY_TYPE_ATTACK_PATTERN);
    await reportDeleteWithElements(testContext, ADMIN_USER, report.standard_id);
  });

  it('should not change the dates when no modified date is sent', async () => {
    const before = await loadRelation(hasCoveredId);
    await upsertHasCovered();
    const after = await loadRelation(hasCoveredId);
    expect(after.modified).toEqual(before.modified);
    expect(after.updated_at).toEqual(before.updated_at);
  });

  it('should not change the dates when the sent modified date is the stored one', async () => {
    const before = await loadRelation(hasCoveredId);
    await upsertHasCovered(new Date(before.modified).toISOString());
    const after = await loadRelation(hasCoveredId);
    expect(after.modified).toEqual(before.modified);
    expect(after.updated_at).toEqual(before.updated_at);
  });

  it('should not change the dates when the sent modified date is older than the stored one', async () => {
    const before = await loadRelation(hasCoveredId);
    await upsertHasCovered(shiftDate(before.modified, -60));
    const after = await loadRelation(hasCoveredId);
    expect(after.modified).toEqual(before.modified);
    expect(after.updated_at).toEqual(before.updated_at);
  });

  it('should refresh the dates when the sent modified date is more recent than the stored one', async () => {
    const before = await loadRelation(hasCoveredId);
    const newModified = shiftDate(before.modified, 1);
    await upsertHasCovered(newModified);
    const after = await loadRelation(hasCoveredId);
    expect(new Date(after.modified).toISOString()).toEqual(newModified);
    expect(new Date(after.updated_at).getTime()).toBeGreaterThan(new Date(before.updated_at).getTime());
    expect(after.coverage_information).toEqual(coverageInformation);
  });

  it('should not refresh the dates of another relationship type with a more recent modified date', async () => {
    const relatedTo = { fromId: attackPatternId, toId: otherAttackPatternId, relationship_type: RELATION_RELATED_TO, description: 'same description' };
    const created = await addStixCoreRelationship(testContext, ADMIN_USER, relatedTo);
    const before = await loadRelation(created.id);
    await addStixCoreRelationship(testContext, ADMIN_USER, { ...relatedTo, modified: shiftDate(before.modified, 1) });
    const after = await loadRelation(created.id);
    expect(after.modified).toEqual(before.modified);
    expect(after.updated_at).toEqual(before.updated_at);
  });
});

// When a has-covered changes, its Security Coverage Result and then its Security Coverage are updated too,
// so the overview "Modification Date" shows that the coverage changed.
describe('Security coverage: a has-covered update updates its result and its coverage', () => {
  const adminContext = { ...testContext, user: ADMIN_USER };
  let report: StoreEntityReport;
  let securityCoverageId: string;
  let resultId: string;
  let attackPatternId: string;
  let hasCoveredId: string;

  const upsertHasCovered = (score: number, modified?: string) => addStixCoreRelationship(testContext, ADMIN_USER, {
    fromId: resultId,
    toId: attackPatternId,
    relationship_type: RELATION_HAS_COVERED,
    coverage_information: [{ coverage_name: 'detection', coverage_score: score }],
    ...(modified ? { modified } : {}),
  });
  const loadDates = async () => {
    const result = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, resultId, ENTITY_TYPE_SECURITY_COVERAGE_RESULT);
    const coverage = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, securityCoverageId, ENTITY_TYPE_SECURITY_COVERAGE);
    const relation = await storeLoadById<BasicStoreRelation>(testContext, ADMIN_USER, hasCoveredId, ABSTRACT_STIX_CORE_RELATIONSHIP);
    return {
      result: { modified: result.modified, updated_at: result.updated_at },
      coverage: { modified: coverage.modified, updated_at: coverage.updated_at },
      relation: { modified: relation.modified },
    };
  };
  const expectAfter = (after: Date | string, before: Date | string) => expect(new Date(after).getTime()).toBeGreaterThan(new Date(before).getTime());
  const expectUpdated = (after: Awaited<ReturnType<typeof loadDates>>, before: Awaited<ReturnType<typeof loadDates>>) => {
    expectAfter(after.result.modified, before.result.modified);
    expectAfter(after.result.updated_at, before.result.updated_at);
    expectAfter(after.coverage.modified, before.coverage.modified);
    expectAfter(after.coverage.updated_at, before.coverage.updated_at);
  };

  beforeAll(async () => {
    report = await addReport(testContext, ADMIN_USER, { name: 'Report for has-covered propagation tests', published: '2026-12-11T10:00:00.000Z' });
    const securityCoverage = await addSecurityCoverage(adminContext, ADMIN_USER, { name: 'sc has-covered propagation', objectCovered: report.standard_id, auto_enrichment_disable: true });
    securityCoverageId = securityCoverage.id;
    const result = await addSecurityCoverageResult(adminContext, ADMIN_USER, { name: 'OAEV propagation', resultOf: securityCoverageId });
    resultId = result.id;
    attackPatternId = (await addAttackPattern(testContext, ADMIN_USER, { name: 'Tested has-covered propagation' })).id;
    hasCoveredId = (await upsertHasCovered(50)).id;
  });

  afterAll(async () => {
    await securityCoverageDelete(testContext, ADMIN_USER, securityCoverageId);
    await stixDomainObjectDelete(testContext, ADMIN_USER, attackPatternId, ENTITY_TYPE_ATTACK_PATTERN);
    await reportDeleteWithElements(testContext, ADMIN_USER, report.standard_id);
  });

  it('should not update the result and the coverage when a has-covered is sent again unchanged', async () => {
    const before = await loadDates();
    await upsertHasCovered(50);
    const after = await loadDates();
    expect(after).toEqual(before);
  });

  it('should update the result and the coverage when the score of a has-covered changes', async () => {
    const before = await loadDates();
    await upsertHasCovered(60);
    expectUpdated(await loadDates(), before);
  });

  it('should update the result and the coverage when a has-covered is refreshed by a more recent modified date', async () => {
    const before = await loadDates();
    await upsertHasCovered(60, shiftDate(before.relation.modified, 1));
    expectUpdated(await loadDates(), before);
  });

  it('should update the result and the coverage when the score of a has-covered is edited by a user', async () => {
    const before = await loadDates();
    await stixCoreRelationshipEditField(testContext, ADMIN_USER, hasCoveredId, [
      { key: 'coverage_information', value: [{ coverage_name: 'detection', coverage_score: 70 }] },
    ]);
    expectUpdated(await loadDates(), before);
  });

  it('should update the coverage when the result is edited', async () => {
    const before = await loadDates();
    await editSecurityCoverageResult(adminContext, ADMIN_USER, resultId, { description: 'New simulation' });
    const after = await loadDates();
    expectAfter(after.coverage.modified, before.coverage.modified);
    expectAfter(after.coverage.updated_at, before.coverage.updated_at);
  });
});
