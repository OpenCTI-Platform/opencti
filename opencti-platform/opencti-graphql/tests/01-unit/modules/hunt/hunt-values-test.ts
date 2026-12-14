import { describe, expect, it } from 'vitest';
import { huntValuesOf } from '../../../../src/modules/hunt/hunt-domain';
import type { BasicStoreEntityHunt, HuntResults } from '../../../../src/modules/hunt/hunt-types';
import { HuntStatus } from '../../../../src/generated/graphql';

const observables = [
  { kind: 'ipv4', value: '185.220.101.34', entity_id: 'i1', entity_type: 'Indicator', entity_name: 'C2 server' },
  { kind: 'ipv4', value: '203.0.113.77', entity_id: 'o2', entity_type: 'IPv4-Addr', entity_name: '203.0.113.77' },
  { kind: 'url', value: 'http://a.example/x', entity_id: 'o3', entity_type: 'Url', entity_name: 'http://a.example/x' },
  { kind: 'ipv4', value: '10.0.0.1', entity_id: 'o4', entity_type: 'IPv4-Addr', entity_name: '10.0.0.1' },
];

const results: HuntResults = {
  executions: [{
    source_id: 'elastic',
    source_name: 'Elastic SOC',
    status: 'completed',
    error: 'timeout',
    searched: 2,
    unsupported: 1,
    failed: 1,
    retention_warning: false,
    duration_ms: 10,
    fields: { ipv4: ['source.ip', 'destination.ip'], url: [] },
    failed_values: ['ipv4:10.0.0.1'],
    searches: [
      { kind: 'ipv4', value: '185.220.101.34', query: 'source.ip : "185.220.101.34" or destination.ip : "185.220.101.34"', link: null },
      { kind: 'ipv4', value: '203.0.113.77', query: 'source.ip : "203.0.113.77" or destination.ip : "203.0.113.77"', link: 'https://kibana/x' },
    ],
  }],
  matches: [{
    kind: 'ipv4',
    value: '185.220.101.34',
    entity_id: 'i1',
    source_id: 'elastic',
    events_count: 42,
    hosts: ['srv-01', 'srv-02'],
    hosts_count: 2,
    first_seen: '2026-12-04T10:00:00.000Z',
    last_seen: '2026-12-09T10:00:00.000Z',
    evidences: [],
    link: null,
  }],
};

const hunt = (status: HuntStatus, withResults: boolean) => ({
  hunt_status: status,
  created_at: new Date(),
  hunt_source_ids: ['elastic'],
  hunt_period_days: 7,
  hunt_period_start: new Date('2026-12-03T00:00:00.000Z'),
  hunt_period_end: new Date('2026-12-10T00:00:00.000Z'),
  hunt_observables: JSON.stringify(observables),
  hunt_results: withResults ? JSON.stringify(results) : undefined,
}) as unknown as BasicStoreEntityHunt;

describe('Hunt: outcome of each value', () => {
  it('should keep seen, not seen, not searched and failed apart', () => {
    const values = huntValuesOf(hunt(HuntStatus.Partial, true));
    expect(values.map((value) => value.outcome)).toEqual(['seen', 'not_seen', 'not_searched', 'failed']);
    expect(values[0]).toMatchObject({ entity_type: 'Indicator', entity_name: 'C2 server', events_count: 42, hosts_count: 2, last_seen: '2026-12-09T10:00:00.000Z' });
    expect(values[1].searches[0]).toMatchObject({ status: 'searched', query: 'source.ip : "203.0.113.77" or destination.ip : "203.0.113.77"', link: 'https://kibana/x' });
    expect(values[2].searches[0]).toMatchObject({ status: 'unsupported', query: null });
  });

  it('should show values as pending while their sources are searched', () => {
    const values = huntValuesOf(hunt(HuntStatus.Running, false));
    expect(values.every((value) => value.outcome === 'pending')).toBe(true);
  });
});
