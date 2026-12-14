import { describe, expect, it } from 'vitest';
import { huntTriggerOf, summarizeHuntStats } from '../../../../src/modules/hunt/hunt-domain';
import type { BasicStoreEntityHunt } from '../../../../src/modules/hunt/hunt-types';
import { HuntStatus, HuntTrigger } from '../../../../src/generated/graphql';

const NOW = new Date('2026-12-10T12:00:00.000Z').getTime();

const hunt = (createdAt: string, fields: Partial<BasicStoreEntityHunt>) => ({
  id: createdAt,
  created_at: new Date(createdAt),
  hunt_status: HuntStatus.Completed,
  hunt_observables_count: 0,
  hunt_matched_count: 0,
  ...fields,
}) as unknown as BasicStoreEntityHunt;

describe('Hunt statistics', () => {
  it('should count each hunt once, by what came of it, on the day it was launched', () => {
    const hunts = [
      hunt('2026-12-10T09:00:00.000Z', { hunt_observables_count: 6, hunt_matched_count: 2, hunt_sighting_ids: ['s1', 's2'], hunt_case_id: 'c1' }),
      // A hunt that saw something while one source failed still counts as seen.
      hunt('2026-12-10T10:00:00.000Z', { hunt_status: HuntStatus.Partial, hunt_observables_count: 3, hunt_matched_count: 1 }),
      hunt('2026-12-09T10:00:00.000Z', { hunt_status: HuntStatus.Failed, hunt_observables_count: 4 }),
      hunt('2026-12-09T11:00:00.000Z', { hunt_observables_count: 10 }),
      hunt('2026-12-10T11:55:00.000Z', { hunt_status: HuntStatus.Running, hunt_observables_count: 1 }),
    ];
    const stats = summarizeHuntStats(hunts, 7, NOW);
    expect(stats.hunts_count).toBe(5);
    expect(stats.values_count).toBe(24);
    expect(stats.with_matches_count).toBe(2);
    expect(stats.sightings_count).toBe(2);
    expect(stats.cases_count).toBe(1);
    expect(stats.per_day).toHaveLength(7);
    expect(stats.per_day[0].date).toBe('2026-12-04');
    expect(stats.per_day[6]).toEqual({ date: '2026-12-10', seen: 2, not_seen: 0, failed: 0, running: 1 });
    expect(stats.per_day[5]).toEqual({ date: '2026-12-09', seen: 0, not_seen: 1, failed: 1, running: 0 });
  });

  it('should leave out hunts launched before the window', () => {
    const stats = summarizeHuntStats([hunt('2026-12-03T23:59:00.000Z', { hunt_observables_count: 5 })], 7, NOW);
    expect(stats.hunts_count).toBe(0);
    expect(stats.values_count).toBe(0);
    expect(stats.per_day.every((day) => day.seen + day.not_seen + day.failed + day.running === 0)).toBe(true);
  });

  it('should read a hunt launched before triggers existed as launched by hand', () => {
    expect(huntTriggerOf(hunt('2026-12-10T09:00:00.000Z', {}))).toBe(HuntTrigger.Manual);
    expect(huntTriggerOf(hunt('2026-12-10T09:00:00.000Z', { hunt_trigger: HuntTrigger.Agent }))).toBe(HuntTrigger.Agent);
  });
});
