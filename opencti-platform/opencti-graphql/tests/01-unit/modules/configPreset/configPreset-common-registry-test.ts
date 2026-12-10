import { describe, expect, it } from 'vitest';
import { toAppliedItem } from '../../../../src/modules/configPreset/registry/common-configPreset-registry';
import type { ConfigPresetComputedItem } from '../../../../src/modules/configPreset/import/configPreset-import-types';

// toAppliedItem is shared by every family whose module reports a result (dashboards, custom views, fintel templates, rules, dissemination lists)
describe('toAppliedItem', () => {
  const computed = { label: 'SOC', exists: false, conflict: false, status: 'created', reason: 'Added as "SOC (2)"' } as ConfigPresetComputedItem;

  it('reports nothing when the module writes what compute expected', () => {
    expect(toAppliedItem({ status: 'created', exists: false, reason: 'Added as "SOC (2)"' }, computed)).toBeUndefined();
  });

  it('reports the status and the reason of the module when the status differs', () => {
    expect(toAppliedItem({ status: 'skipped', exists: true, reason: 'Already up to date' }, computed)).toEqual({ status: 'skipped', reason: 'Already up to date' });
  });

  it('reports the reason of the module when only the reason differs, with the same status', () => {
    expect(toAppliedItem({ status: 'created', exists: false, reason: 'Added as "SOC (1)"' }, computed)).toEqual({ status: 'created', reason: 'Added as "SOC (1)"' });
  });

  it('throws the reason of a failure', () => {
    expect(() => toAppliedItem({ status: 'failed', exists: false, reason: 'name: Invalid input' }, computed)).toThrow('name: Invalid input');
  });
});
