import { describe, expect, it } from 'vitest';
import { groupAutoIntegrationAssignation } from '../../../src/domain/group';

describe('groupAutoIntegrationAssignation', () => {
  it('returns an empty list for a group created before the attribute existed', () => {
    expect(groupAutoIntegrationAssignation({})).toEqual([]);
  });

  it('returns the stored value when the attribute is set', () => {
    expect(groupAutoIntegrationAssignation({ auto_integration_assignation: ['global'] })).toEqual(['global']);
  });
});
