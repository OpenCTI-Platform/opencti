import { describe, it, expect } from 'vitest';
import '../../../src/modules/index';
import { convertStoreToStix_2_1 } from '../../../src/database/stix-2-1-converter';
import { STIX_EXT_MITRE, STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { CustomFieldValue } from '../../../src/modules/customField/custom-field-types';
import { ATTACK_PATTERN_INSTANCE } from './stix-2-0-converter-fixtures/SDOs/techniques/attack-pattern';
import { COURSE_OF_ACTION_INSTANCE } from './stix-2-0-converter-fixtures/SDOs/techniques/course-of-action';
import { REPORT_INSTANCE } from './stix-2-0-converter-fixtures/SDOs/containers/report';

const CUSTOM_FIELD_VALUES: CustomFieldValue[] = [
  { field_id: 'cf-review-note', field_name: 'x_opencti_cf_review_note', string_value: 'to review' },
  { field_id: 'cf-review-score', field_name: 'x_opencti_cf_review_score', int_value: 42 },
];

// Regression test for #20915: custom field values must reach the OpenCTI extension of every SDO,
// as playbook triggers and manual enrollment test custom field filters against it.
describe('STIX 2.1 converter - custom field values in the OpenCTI extension', () => {
  it.each([
    ['Attack-Pattern', ATTACK_PATTERN_INSTANCE],
    ['Course-Of-Action', COURSE_OF_ACTION_INSTANCE],
    ['Report', REPORT_INSTANCE],
  ])('should keep custom field values on %s', (type, instance) => {
    const internalId = 'b3f6c1a2-4d5e-4f60-8a7b-9c0d1e2f3a4b';
    const stix = convertStoreToStix_2_1({ ...instance, internal_id: internalId, custom_field_values: CUSTOM_FIELD_VALUES } as any) as any;
    expect(stix.extensions[STIX_EXT_OCTI].x_opencti_cf_review_note).toBe('to review');
    expect(stix.extensions[STIX_EXT_OCTI].x_opencti_cf_review_score).toBe(42);
    // the rest of the OpenCTI extension is still there
    expect(stix.extensions[STIX_EXT_OCTI].id).toBe(internalId);
    expect(stix.extensions[STIX_EXT_OCTI].type).toBe(type);
  });

  it.each([
    ['Attack-Pattern', ATTACK_PATTERN_INSTANCE],
    ['Course-Of-Action', COURSE_OF_ACTION_INSTANCE],
  ])('should keep the MITRE extension on %s', (_type, instance) => {
    const withoutCustomFields = convertStoreToStix_2_1(instance as any) as any;
    const withCustomFields = convertStoreToStix_2_1({ ...instance, custom_field_values: CUSTOM_FIELD_VALUES } as any) as any;
    expect(withCustomFields.extensions[STIX_EXT_MITRE]).toEqual(withoutCustomFields.extensions[STIX_EXT_MITRE]);
  });
});
