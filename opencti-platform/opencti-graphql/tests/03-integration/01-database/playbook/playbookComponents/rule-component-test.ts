import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PLAYBOOK_COMPONENTS } from '../../../../../src/modules/playbook/playbook-components';
import { createEntity, deleteElementById, stixLoadById } from '../../../../../src/database/middleware';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import type { StixSighting } from '../../../../../src/types/stix-2-1-sro';
import type { StixObject } from '../../../../../src/types/stix-2-1-common';
import { addIndicator } from '../../../../../src/modules/indicator/indicator-domain';
import { ENTITY_TYPE_INDICATOR } from '../../../../../src/modules/indicator/indicator-types';
import { ENTITY_IPV4_ADDR } from '../../../../../src/schema/stixCyberObservable';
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
});
