import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PLAYBOOK_COMPONENTS } from '../../../../../src/modules/playbook/playbook-components';
import { createEntity, deleteElementById, stixLoadById } from '../../../../../src/database/middleware';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import type { StixSighting } from '../../../../../src/types/stix-2-1-sro';
import type { StixObject } from '../../../../../src/types/stix-2-1-common';
import { addIndicator } from '../../../../../src/modules/indicator/indicator-domain';
import { ENTITY_TYPE_INDICATOR } from '../../../../../src/modules/indicator/indicator-types';
import { ENTITY_IPV4_ADDR } from '../../../../../src/schema/stixCyberObservable';
import { addReport } from '../../../../../src/domain/report';
import { addAttackPattern } from '../../../../../src/domain/attackPattern';
import { addStixCoreRelationship } from '../../../../../src/domain/stixCoreRelationship';
import { addSecurityCoverage, securityCoverageDelete } from '../../../../../src/modules/securityCoverage/securityCoverage-domain';
import { addSecurityCoverageResult } from '../../../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-domain';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_CONTAINER_REPORT } from '../../../../../src/schema/stixDomainObject';
import { RELATION_HAS_COVERED } from '../../../../../src/schema/stixCoreRelationship';
import { testExecutor } from './playbook-components-test-utils';

const PLAYBOOK_RULE_COMPONENT = PLAYBOOK_COMPONENTS.PLAYBOOK_RULE_COMPONENT;

describe('PLAYBOOK_RULE_COMPONENT', () => {
  describe('resolve_neighbors', () => {
    it('should resolve sighting_of and where_sighted of a sighting', async () => {
      const sighting = await stixLoadById(testContext, ADMIN_USER, 'sighting--ee20065d-2555-424f-ad9e-0f8428623c75') as StixSighting;
      expect(sighting).toBeDefined();
      const result = await PLAYBOOK_RULE_COMPONENT.executor(testExecutor({
        mainId: sighting.id,
        bundleObjects: [sighting],
        configuration: { rule: 'resolve_neighbors', inferences: false },
      }));

      expect(result.output_port).toEqual('out');
      const resultIds = result.bundle.objects.map((o) => o.id);
      expect(resultIds).toContain(sighting.sighting_of_ref);
      sighting.where_sighted_refs.forEach((whereSightedRef) => {
        expect(resultIds).toContain(whereSightedRef);
      });
    });
  });

  // Indicator -- (based-on) --> IPv4-Addr
  describe('based-on resolution', () => {
    const IP_VALUE = '198.51.100.21';
    let indicatorInternalId: string;
    let observableInternalId: string;
    let indicator: StixObject;
    let observable: StixObject;

    beforeAll(async () => {
      const createdObservable = await createEntity(testContext, ADMIN_USER, { value: IP_VALUE }, ENTITY_IPV4_ADDR);
      observableInternalId = createdObservable.internal_id;
      const createdIndicator = await addIndicator(testContext, ADMIN_USER, {
        name: `Playbook rule test ${IP_VALUE}`,
        pattern: `[ipv4-addr:value = '${IP_VALUE}']`,
        pattern_type: 'stix',
        x_opencti_main_observable_type: ENTITY_IPV4_ADDR,
        basedOn: [observableInternalId],
      });
      indicatorInternalId = createdIndicator.internal_id;
      indicator = await stixLoadById(testContext, ADMIN_USER, indicatorInternalId) as StixObject;
      observable = await stixLoadById(testContext, ADMIN_USER, observableInternalId) as StixObject;
    });

    afterAll(async () => {
      await deleteElementById(testContext, ADMIN_USER, indicatorInternalId, ENTITY_TYPE_INDICATOR);
      await deleteElementById(testContext, ADMIN_USER, observableInternalId, ENTITY_IPV4_ADDR);
    });

    it('resolve_observables should add the observables an indicator is based on', async () => {
      const result = await PLAYBOOK_RULE_COMPONENT.executor(testExecutor({
        mainId: indicator.id,
        bundleObjects: [indicator],
        configuration: { rule: 'resolve_observables', inferences: false },
      }));

      expect(result.output_port).toEqual('out');
      const resultIds = result.bundle.objects.map((o) => o.id);
      expect(resultIds).toContain(observable.id);
      // the indicator must not be added to the bundle a second time
      expect(resultIds.filter((id) => id === indicator.id)).toHaveLength(1);
    });

    it('resolve_indicators should add the indicators based on an observable', async () => {
      const result = await PLAYBOOK_RULE_COMPONENT.executor(testExecutor({
        mainId: observable.id,
        bundleObjects: [observable],
        configuration: { rule: 'resolve_indicators', inferences: false },
      }));

      expect(result.output_port).toEqual('out');
      const resultIds = result.bundle.objects.map((o) => o.id);
      expect(resultIds).toContain(indicator.id);
      expect(resultIds.filter((id) => id === observable.id)).toHaveLength(1);
    });
  });

  // Security Coverage -- (object-covered) --> Report
  // Security Coverage Result -- (result-of) --> Security Coverage
  // Security Coverage Result -- (has-covered) --> Attack Pattern
  describe('security coverage resolution', () => {
    const adminContext = { ...testContext, user: ADMIN_USER };
    const internalIdsToDelete: { id: string; type: string }[] = [];
    const securityCoverageIdsToDelete: string[] = [];
    let securityCoverage: StixObject;
    let emptySecurityCoverage: StixObject;
    let coveredReport: StixObject;
    let emptyCoveredReport: StixObject;
    let results: StixObject[];
    let hasCoveredIds: string[];
    let testedEntityIds: string[];

    const createReport = async (name: string) => {
      const report = await addReport(testContext, ADMIN_USER, { name, published: '2026-12-17T10:00:00.000Z' });
      internalIdsToDelete.push({ id: report.internal_id, type: ENTITY_TYPE_CONTAINER_REPORT });
      return report;
    };

    const createSecurityCoverage = async (name: string, coveredId: string) => {
      // A security coverage is identified by its covered entity: each coverage gets its own report.
      const created = await addSecurityCoverage(adminContext, ADMIN_USER, { name, objectCovered: coveredId, auto_enrichment_disable: true });
      securityCoverageIdsToDelete.push(created.internal_id);
      return created;
    };

    // Creates a result with one has-covered relationship to a new attack pattern.
    const createTestedResult = async (securityCoverageId: string, name: string) => {
      const result = await addSecurityCoverageResult(adminContext, ADMIN_USER, { name, resultOf: securityCoverageId });
      const attackPattern = await addAttackPattern(testContext, ADMIN_USER, { name: `${name} tested attack pattern` });
      internalIdsToDelete.push({ id: attackPattern.internal_id, type: ENTITY_TYPE_ATTACK_PATTERN });
      const hasCovered = await addStixCoreRelationship(testContext, ADMIN_USER, {
        fromId: result.internal_id,
        toId: attackPattern.internal_id,
        relationship_type: RELATION_HAS_COVERED,
        coverage_information: [{ coverage_name: 'detection', coverage_score: 50 }],
      });
      return { result, attackPattern, hasCovered };
    };

    const runRule = async (main: StixObject, configuration: object) => {
      return PLAYBOOK_RULE_COMPONENT.executor(testExecutor({ mainId: main.id, bundleObjects: [main], configuration }));
    };

    beforeAll(async () => {
      const report = await createReport('Playbook rule covered report');
      const emptyReport = await createReport('Playbook rule covered report without result');
      const created = await createSecurityCoverage('Playbook rule security coverage', report.internal_id);
      const emptyCreated = await createSecurityCoverage('Playbook rule security coverage without result', emptyReport.internal_id);
      const tested = [
        await createTestedResult(created.internal_id, 'Playbook rule result one'),
        await createTestedResult(created.internal_id, 'Playbook rule result two'),
      ];
      securityCoverage = await stixLoadById(testContext, ADMIN_USER, created.internal_id) as StixObject;
      emptySecurityCoverage = await stixLoadById(testContext, ADMIN_USER, emptyCreated.internal_id) as StixObject;
      coveredReport = await stixLoadById(testContext, ADMIN_USER, report.internal_id) as StixObject;
      emptyCoveredReport = await stixLoadById(testContext, ADMIN_USER, emptyReport.internal_id) as StixObject;
      results = await Promise.all(tested.map(({ result }) => stixLoadById(testContext, ADMIN_USER, result.internal_id) as Promise<StixObject>));
      hasCoveredIds = tested.map(({ hasCovered }) => hasCovered.standard_id);
      testedEntityIds = tested.map(({ attackPattern }) => attackPattern.standard_id);
    });

    afterAll(async () => {
      // Deleting a coverage deletes its results, and their has-covered relationships with them.
      for (const securityCoverageId of securityCoverageIdsToDelete) {
        await securityCoverageDelete(testContext, ADMIN_USER, securityCoverageId);
      }
      for (const { id, type } of internalIdsToDelete) {
        await deleteElementById(testContext, ADMIN_USER, id, type);
      }
    });

    describe('resolve_security_coverage', () => {
      // A configuration saved without include_tested_entities is read as false.
      it.each([
        { label: 'without include_tested_entities', configuration: { rule: 'resolve_security_coverage', inferences: false } },
        { label: 'with include_tested_entities false', configuration: { rule: 'resolve_security_coverage', inferences: false, include_tested_entities: false } },
      ])('should add the covered entity and the results, $label', async ({ configuration }) => {
        const result = await runRule(securityCoverage, configuration);

        expect(result.output_port).toEqual('out');
        const resultIds = result.bundle.objects.map((o) => o.id);
        expect(resultIds).toContain(coveredReport.id);
        results.forEach((securityCoverageResult) => {
          expect(resultIds).toContain(securityCoverageResult.id);
        });
        [...hasCoveredIds, ...testedEntityIds].forEach((testedId) => {
          expect(resultIds).not.toContain(testedId);
        });
        // the security coverage must not be added to the bundle a second time
        expect(resultIds.filter((id) => id === securityCoverage.id)).toHaveLength(1);
      });

      it('should also add the has-covered relationships of the results and the tested entities with include_tested_entities', async () => {
        const result = await runRule(securityCoverage, { rule: 'resolve_security_coverage', inferences: false, include_tested_entities: true });

        expect(result.output_port).toEqual('out');
        const resultIds = result.bundle.objects.map((o) => o.id);
        [coveredReport.id, ...results.map((o) => o.id), ...hasCoveredIds, ...testedEntityIds].forEach((expectedId) => {
          expect(resultIds).toContain(expectedId);
        });
        expect(resultIds).toHaveLength(new Set(resultIds).size);
      });

      it('should add only the covered entity of a security coverage without result', async () => {
        const result = await runRule(emptySecurityCoverage, { rule: 'resolve_security_coverage', inferences: false, include_tested_entities: true });

        expect(result.output_port).toEqual('out');
        expect(result.bundle.objects.map((o) => o.id)).toEqual([emptySecurityCoverage.id, emptyCoveredReport.id]);
      });

      it.each([
        { label: 'a report', main: () => coveredReport },
        { label: 'a security coverage result', main: () => results[0] },
      ])('should leave the bundle unmodified when the entity is $label', async ({ main }) => {
        const result = await runRule(main(), { rule: 'resolve_security_coverage', inferences: false, include_tested_entities: true });

        expect(result.output_port).toEqual('unmodified');
        expect(result.bundle.objects).toHaveLength(1);
      });
    });

    describe('resolve_neighbors', () => {
      it('should add the has-covered relationships and the tested entities of a security coverage result', async () => {
        const result = await runRule(results[0], { rule: 'resolve_neighbors', inferences: false });

        expect(result.output_port).toEqual('out');
        const resultIds = result.bundle.objects.map((o) => o.id);
        expect(resultIds).toContain(hasCoveredIds[0]);
        expect(resultIds).toContain(testedEntityIds[0]);
      });
    });
  });
});
