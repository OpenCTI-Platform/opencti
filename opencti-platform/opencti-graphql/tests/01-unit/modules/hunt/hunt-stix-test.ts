import { describe, expect, it } from 'vitest';
import '../../../../src/modules/index';
import { convertHuntToStix_2_0, convertHuntToStix_2_1 } from '../../../../src/modules/hunt/hunt-converter';
import { ENTITY_TYPE_HUNT, type StoreEntityHunt } from '../../../../src/modules/hunt/hunt-types';
import { ENTITY_TYPE_HUNT_RUN } from '../../../../src/modules/hunt/huntRun/huntRun-types';
import { generateStandardId } from '../../../../src/schema/identifier';
import { isStixExportableInStreamData } from '../../../../src/schema/stixCoreObject';
import type { StoreObject } from '../../../../src/types/store';

const REPORT = { standard_id: 'report--1b2c3d4e-5f60-5a7b-8c9d-0e1f2a3b4c5d' };
const INDICATOR = { standard_id: 'indicator--a01b2c3d-4e5f-5a6b-8c7d-9e0f1a2b3c4d' };
const PLATFORM = { standard_id: 'identity--c801c762-92e8-58b6-9bcb-6fa805f902cb' };

const HUNT = {
  id: '6f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0',
  internal_id: '6f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0',
  standard_id: 'hunt--8e2f1a3b-4c5d-5e6f-8a7b-9c0d1e2f3a4b',
  entity_type: ENTITY_TYPE_HUNT,
  created: '2026-12-18T10:04:59.276Z',
  modified: '2026-12-18T10:24:35.407Z',
  name: 'Spring campaign',
  hypothesis: 'The campaign reached us',
  hunt_period_days: 30,
  huntStartsFrom: [REPORT, INDICATOR],
  huntScope: [PLATFORM],
} as unknown as StoreEntityHunt;

describe('Hunt STIX representation', () => {
  it.each([['2.1', convertHuntToStix_2_1], ['2.0', convertHuntToStix_2_0]])('should share the question in STIX %s', (_, convert) => {
    expect(convert(HUNT)).toMatchObject({
      id: HUNT.standard_id,
      type: 'hunt',
      name: 'Spring campaign',
      hypothesis: 'The campaign reached us',
      hunt_period_days: 30,
      starts_from_refs: [REPORT.standard_id, INDICATOR.standard_id],
      looks_for_refs: [],
      hunt_scope_refs: [PLATFORM.standard_id],
    });
  });

  it('should identify a hunt by its name and starting objects, as pycti does', () => {
    // The same expected value is in client-python/tests/01-unit/entity/test_hunt.py
    const expected = 'hunt--9d02a6ab-56b8-582b-a07d-34d69973afd4';
    expect(generateStandardId(ENTITY_TYPE_HUNT, { name: ' Spring Campaign', huntStartsFrom: [REPORT, INDICATOR] })).toEqual(expected);
    expect(generateStandardId(ENTITY_TYPE_HUNT, { name: 'spring campaign', huntStartsFrom: [INDICATOR, REPORT] })).toEqual(expected);
    expect(generateStandardId(ENTITY_TYPE_HUNT, { name: 'spring campaign', huntStartsFrom: [REPORT] })).not.toEqual(expected);
  });

  it('should keep runs out of the streams', () => {
    expect(isStixExportableInStreamData({ entity_type: ENTITY_TYPE_HUNT } as StoreObject)).toBe(true);
    expect(isStixExportableInStreamData({ entity_type: ENTITY_TYPE_HUNT_RUN } as StoreObject)).toBe(false);
  });
});
