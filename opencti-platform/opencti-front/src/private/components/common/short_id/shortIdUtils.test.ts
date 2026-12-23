import { describe, it, expect } from 'vitest';
import { computeShortIdState } from './shortIdUtils';

describe('RFC-OCTI-0025/TST-015 computeShortIdState', () => {
  it('should hide the short ID when the feature is off', () => {
    expect(computeShortIdState({ entity_type: 'Case-Incident', x_opencti_short_id: 'IR-17' }, false)).toEqual({ kind: 'hidden' });
  });

  it('should hide the short ID for a type that is not numbered', () => {
    expect(computeShortIdState({ entity_type: 'Malware', x_opencti_short_id: null }, true)).toEqual({ kind: 'hidden' });
  });

  it('should hide the short ID when there is no entity', () => {
    expect(computeShortIdState(null, true)).toEqual({ kind: 'hidden' });
  });

  it('should return the short ID once assigned', () => {
    expect(computeShortIdState({ entity_type: 'Task', x_opencti_short_id: 'TASK-3' }, true)).toEqual({ kind: 'assigned', shortId: 'TASK-3' });
  });

  it('should say the short ID comes on validation for an entity created in a draft', () => {
    const entity = { entity_type: 'Report', x_opencti_short_id: null, draftVersion: { draft_operation: 'create' } };
    expect(computeShortIdState(entity, true)).toEqual({ kind: 'onValidation' });
  });

  it('should keep the short ID of an existing entity updated in a draft', () => {
    const entity = { entity_type: 'Report', x_opencti_short_id: 'RPT-8', draftVersion: { draft_operation: 'update' } };
    expect(computeShortIdState(entity, true)).toEqual({ kind: 'assigned', shortId: 'RPT-8' });
  });

  it('should show nothing for an existing entity without short ID updated in a draft', () => {
    const entity = { entity_type: 'Report', x_opencti_short_id: null, draftVersion: { draft_operation: 'update' } };
    expect(computeShortIdState(entity, true)).toEqual({ kind: 'hidden' });
  });

  it('should show nothing for an existing entity that has no short ID yet', () => {
    expect(computeShortIdState({ entity_type: 'Grouping', x_opencti_short_id: null }, true)).toEqual({ kind: 'hidden' });
  });
});
