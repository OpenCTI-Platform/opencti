import { describe, expect, it } from 'vitest';
import { buildPirEditHistoryEntry, buildPirRecheckHistoryEntry, pirChangedFields } from '../../../../src/modules/pir/pir-history';

const pir = {
  internal_id: 'pir-1',
  name: 'Energy threats',
  restricted_members: [{ id: 'ALL', access_right: 'view' }],
};

describe('pirChangedFields', () => {
  it('keeps the edited configuration fields in a fixed order', () => {
    expect(pirChangedFields(['pir_rescan', 'pir_criteria', 'name', 'pir_rescan_days'])).toEqual(['name', 'pir_rescan_days', 'pir_criteria']);
  });
  it('returns nothing when no configuration field changed', () => {
    expect(pirChangedFields(['pir_rescan'])).toEqual([]);
  });
});

describe('buildPirEditHistoryEntry', () => {
  it('builds a history entry of the PIR, readable through its logs, with the changed fields', () => {
    const entry = buildPirEditHistoryEntry(pir, 'user-1', ['name', 'pir_criteria'], new Date('2026-12-04T10:00:00.000Z'));
    expect(entry.entity_type).toBe('History');
    expect(entry.event_type).toBe('mutation');
    expect(entry.event_scope).toBe('update');
    expect(entry.user_id).toBe('user-1');
    expect(entry.timestamp).toBe('2026-12-04T10:00:00.000Z');
    expect(entry.restricted_members).toEqual(pir.restricted_members);
    expect(entry.context_data).toMatchObject({
      id: 'pir-1',
      entity_id: 'pir-1',
      entity_type: 'Pir',
      entity_name: 'Energy threats',
      pir_ids: ['pir-1'],
      pir_changed_fields: ['name', 'pir_criteria'],
    });
    expect(entry.context_data.message).toBe('updates the PIR: name, pir_criteria');
    expect(entry.internal_id).toBeTruthy();
    expect(entry.standard_id).toMatch(/^history--/);
  });
});

describe('buildPirRecheckHistoryEntry', () => {
  it('lists the removed entities with their count', () => {
    const entry = buildPirRecheckHistoryEntry(pir, 'manager', { removed: 3, removed_ids: ['a', 'b', 'c'] }, new Date('2026-12-04T11:00:00.000Z'));
    expect(entry.context_data).toMatchObject({
      entity_id: 'pir-1',
      pir_ids: ['pir-1'],
      pir_removed_count: 3,
      pir_removed_ids: ['a', 'b', 'c'],
      message: 'finished checking the look-back period, 3 entities removed',
    });
  });
  it('keeps the count beyond the stored ids', () => {
    const entry = buildPirRecheckHistoryEntry(pir, 'manager', { removed: 900, removed_ids: ['a'] }, new Date());
    expect(entry.context_data.pir_removed_count).toBe(900);
    expect(entry.context_data.pir_removed_ids).toEqual(['a']);
  });
});
