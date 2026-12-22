import '../../../src/modules/index';
import { describe, expect, it } from 'vitest';
import { isEmptyFieldValue, refNoteOrganizations } from '../../../src/database/change-type';
import { ENTITY_HASHED_OBSERVABLE_STIX_FILE } from '../../../src/schema/stixCyberObservable';
import { ENTITY_TYPE_LOCATION_COUNTRY } from '../../../src/schema/stixDomainObject';
import { FROM_START_STR, UNTIL_END_STR } from '../../../src/utils/format';

describe('RFC-OCTI-0013/TST-002 Dropped ref note organizations', () => {
  it('keeps unrestricted types (such as Location) in the entity note', () => {
    expect(refNoteOrganizations(['org-a'], { entity_type: ENTITY_TYPE_LOCATION_COUNTRY, organizationIds: [] })).toBeUndefined();
  });

  it('keeps targets visible to every reader of the entity in the entity note', () => {
    expect(refNoteOrganizations(['org-a'], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: ['org-a', 'org-b'] })).toBeUndefined();
    expect(refNoteOrganizations([], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: ['org-a'] })).toBeUndefined();
    expect(refNoteOrganizations([], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: [] })).toBeUndefined();
  });

  it('isolates targets not shared with the entity organizations to their intersection', () => {
    // Platform-org-only target on an entity shared with org-a -> dedicated platform-org-only note ([])
    expect(refNoteOrganizations(['org-a'], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: [] })).toEqual([]);
    // Disjoint organizations -> dedicated platform-org-only note ([]) so neither side leaks to the other
    expect(refNoteOrganizations(['org-a'], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: ['org-b'] })).toEqual([]);
    // Partial overlap -> dedicated note restricted to the shared intersection only
    expect(refNoteOrganizations(['org-a', 'org-b'], { entity_type: ENTITY_HASHED_OBSERVABLE_STIX_FILE, organizationIds: ['org-b', 'org-c'] })).toEqual(['org-b']);
  });

  it('treats sentinel dates as empty only on interval boundary attributes', () => {
    expect(isEmptyFieldValue('first_seen', FROM_START_STR)).toBe(true);
    expect(isEmptyFieldValue('last_seen', UNTIL_END_STR)).toBe(true);
    expect(isEmptyFieldValue('date_of_birth', FROM_START_STR)).toBe(false);
    expect(isEmptyFieldValue('first_seen', '2025-05-01T00:00:00.000Z')).toBe(false);
  });
});
