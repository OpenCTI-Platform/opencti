import { describe, expect, it } from 'vitest';
import { filterPlaybookSkippedEventsForUser } from '../../../../src/modules/playbook/playbook-skipped-events';
import type { PlaybookSkippedEvent } from '../../../../src/database/redis';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as unknown as AuthContext;
const GREEN = 'marking-definition--green';
const RED = 'marking-definition--red';

// A reader with TLP:GREEN only, no bypass, no organization
const reader = {
  id: 'reader-id',
  internal_id: 'reader-id',
  capabilities: [{ name: 'KNOWLEDGE' }, { name: 'AUTOMATION' }],
  allowed_marking: [{ standard_id: GREEN }],
  groups: [],
  organizations: [],
  inside_platform_organization: false,
} as unknown as AuthUser;

const event = (id: string, markings: string[] | undefined): PlaybookSkippedEvent => ({
  event_id: `1765463000000-${id}`,
  event_date: '2026-12-11T14:00:00.000Z',
  event_type: 'update',
  entity_id: `report--${id}`,
  entity_type: 'Report',
  entity_name: `Report ${id}`,
  reason: 'filter_mismatch',
  filter_key: 'objectMarking',
  filter_operator: 'not_has_changed',
  object_marking_refs: markings,
  granted_refs: [],
  authorized_members: [],
});

describe('filterPlaybookSkippedEventsForUser', () => {
  it('drops the rows of elements the reader cannot access', () => {
    const rows = filterPlaybookSkippedEventsForUser(context, reader, [event('a', [GREEN]), event('b', [RED]), event('c', [])], false);
    expect(rows.map((r) => r.entity_id)).toEqual(['report--a', 'report--c']);
  });

  it('never returns the access fields of a row', () => {
    const [row] = filterPlaybookSkippedEventsForUser(context, reader, [event('a', [GREEN])], false);
    expect(row).not.toHaveProperty('object_marking_refs');
    expect(row).not.toHaveProperty('granted_refs');
    expect(row).not.toHaveProperty('authorized_members');
  });

  it('drops a row recorded without its access fields', () => {
    expect(filterPlaybookSkippedEventsForUser(context, reader, [event('a', undefined)], false)).toEqual([]);
  });
});
