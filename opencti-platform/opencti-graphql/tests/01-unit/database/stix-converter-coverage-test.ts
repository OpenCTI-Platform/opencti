import { describe, it, expect } from 'vitest';
import '../../../src/modules/index';
import { convertStoreToStix_2_1 } from '../../../src/database/stix-2-1-converter';
import { convertStoreToStix_2_0 } from '../../../src/database/stix-2-0-converter';
import { RELATION_HAS_COVERED } from '../../../src/schema/stixCoreRelationship';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { StoreRelation } from '../../../src/types/store';
import type { StixRelation } from '../../../src/types/stix-2-1-sro';
import type { StixRelation as Stix2Relation } from '../../../src/types/stix-2-0-sro';
import { RELATION_INSTANCE } from './stix-2-0-converter-fixtures/SROs/relation';

const HAS_COVERED_INSTANCE = {
  ...RELATION_INSTANCE,
  entity_type: RELATION_HAS_COVERED,
  relationship_type: RELATION_HAS_COVERED,
  from: {
    standard_id: 'security-coverage-result--1b2c3d4e-5f60-5a7b-8c9d-0e1f2a3b4c5d',
    internal_id: '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f',
    entity_type: 'Security-Coverage-Result',
  },
  to: {
    standard_id: 'attack-pattern--a01b2c3d-4e5f-5a6b-8c7d-9e0f1a2b3c4d',
    internal_id: '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a',
    entity_type: 'Attack-Pattern',
  },
  fromId: '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f',
  fromType: 'Security-Coverage-Result',
  toId: '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a',
  toType: 'Attack-Pattern',
  coverage_information: [
    { coverage_name: 'Detection', coverage_score: 50 },
    { coverage_name: 'Prevention', coverage_score: 30 },
  ],
} as unknown as StoreRelation;

const { coverage_information: _, ...HAS_COVERED_WITHOUT_SCORES_INSTANCE } = HAS_COVERED_INSTANCE;

const EXPECTED_COVERAGE = [
  { name: 'Detection', score: 50 },
  { name: 'Prevention', score: 30 },
];

// Regression test for #20724: the STIX of a has-covered relationship did not carry its scores,
// so a playbook re-ingesting it ("Send for ingestion") replaced them with an empty list.
describe('STIX converters - scores of a has-covered relationship', () => {
  it('should export the scores at the top level in STIX 2.1', () => {
    const stix = convertStoreToStix_2_1(HAS_COVERED_INSTANCE) as StixRelation;
    expect(stix.x_opencti_coverage).toEqual(EXPECTED_COVERAGE);
    expect(stix.extensions[STIX_EXT_OCTI]).not.toHaveProperty('coverage');
    expect(stix.extensions[STIX_EXT_OCTI]).not.toHaveProperty('x_opencti_coverage');
  });

  it('should not export x_opencti_coverage in STIX 2.1 without scores', () => {
    const stix = convertStoreToStix_2_1(HAS_COVERED_WITHOUT_SCORES_INSTANCE as StoreRelation);
    expect(stix).not.toHaveProperty('x_opencti_coverage');
  });

  it('should not export x_opencti_coverage in STIX 2.1 with an empty list of scores', () => {
    const stix = convertStoreToStix_2_1({ ...HAS_COVERED_INSTANCE, coverage_information: [] } as StoreRelation);
    expect(stix).not.toHaveProperty('x_opencti_coverage');
  });

  it('should not export x_opencti_coverage in STIX 2.1 for another relationship', () => {
    const stix = convertStoreToStix_2_1(RELATION_INSTANCE);
    expect(stix).not.toHaveProperty('x_opencti_coverage');
  });

  it('should export the scores at the top level in STIX 2.0', () => {
    const stix = convertStoreToStix_2_0(HAS_COVERED_INSTANCE) as Stix2Relation;
    expect(stix.x_opencti_coverage).toEqual(EXPECTED_COVERAGE);
  });

  it('should not export x_opencti_coverage in STIX 2.0 without scores', () => {
    const stix = convertStoreToStix_2_0(HAS_COVERED_WITHOUT_SCORES_INSTANCE as StoreRelation);
    expect(stix).not.toHaveProperty('x_opencti_coverage');
  });
});

// The last result date of a has-covered must survive an export / import (sync, playbook, bundle) (#20949)
describe('STIX converters - last result date of a has-covered relationship', () => {
  const WITH_LAST_RESULT = { ...HAS_COVERED_INSTANCE, coverage_last_result: '2026-12-10T08:00:00.000Z' } as StoreRelation;

  it('should export the last result date at the top level in STIX 2.1', () => {
    const stix = convertStoreToStix_2_1(WITH_LAST_RESULT) as StixRelation;
    expect(stix.x_opencti_coverage_last_result).toEqual('2026-12-10T08:00:00.000Z');
    expect(stix.extensions[STIX_EXT_OCTI]).not.toHaveProperty('coverage_last_result');
  });

  it('should export the last result date in STIX 2.0', () => {
    const stix = convertStoreToStix_2_0(WITH_LAST_RESULT) as Stix2Relation;
    expect(stix.x_opencti_coverage_last_result).toEqual('2026-12-10T08:00:00.000Z');
  });

  it('should not export x_opencti_coverage_last_result without date', () => {
    expect(convertStoreToStix_2_1(HAS_COVERED_INSTANCE)).not.toHaveProperty('x_opencti_coverage_last_result');
    expect(convertStoreToStix_2_0(HAS_COVERED_INSTANCE)).not.toHaveProperty('x_opencti_coverage_last_result');
  });
});
