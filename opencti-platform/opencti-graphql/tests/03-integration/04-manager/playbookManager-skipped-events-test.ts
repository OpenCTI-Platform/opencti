import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { findPlaybookSkippedEvents } from '../../../src/modules/playbook/playbook-skipped-events';
import type { AuthUser } from '../../../src/types/user';
import { playbookAdd, playbookAddNode, playbookDelete, playbookEdit } from '../../../src/modules/playbook/playbook-domain';
import { playbookStreamHandler } from '../../../src/manager/playbookManager/playbookManager';
import { getPlaybookSkippedEvents, PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH } from '../../../src/database/redis';
import * as redis from '../../../src/database/redis';
import { resetCacheForEntity } from '../../../src/database/cache';
import { ENTITY_TYPE_PLAYBOOK } from '../../../src/modules/playbook/playbook-types';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { MARKING_TLP_GREEN, MARKING_TLP_RED } from '../../../src/schema/identifier';
import type { SseEvent, StreamDataEvent } from '../../../src/types/event';

// Issue #21045 acceptance criteria, through the stream handler with Redis:
// 1. an event the entry filter rejects is listed with the filter and its operator,
// 2. an event type the entry does not listen to is listed,
// 3. the list is read back filtered by the reader's markings,
// 4. a burst of 1,000 events is not measurably slower with the recording than without it.

const READ_SKIPPED = gql`
  query playbookSkipped($id: String!) {
    playbook(id: $id) {
      id
      skipped_events { event_id entity_id reason filter_key filter_operator }
    }
  }
`;

const ENTRY_FILTERS = JSON.stringify({
  mode: 'and',
  filters: [
    { key: ['entity_type'], values: ['Report'], operator: 'eq', mode: 'or' },
    { key: ['objectMarking'], values: [MARKING_TLP_GREEN], operator: 'eq', mode: 'or' },
  ],
  filterGroups: [],
});

let eventCounter = 0;
const nextEventId = () => {
  eventCounter += 1;
  return `${Date.now()}-${eventCounter}`;
};

// A Report event as the stream carries it: the markings are STIX ids, the extension holds the OpenCTI type
const reportEvent = (type: 'create' | 'update' | 'delete', name: string, markings: string[]): SseEvent<StreamDataEvent> => {
  const id = `report--${crypto.randomUUID()}`;
  return {
    id: nextEventId(),
    event: type,
    data: {
      version: '4',
      type,
      scope: 'external',
      message: `${type} ${name}`,
      origin: { user_id: ADMIN_USER.id },
      data: {
        id,
        type: 'report',
        spec_version: '2.1',
        name,
        published: '2026-12-21T00:00:00.000Z',
        object_marking_refs: markings,
        extensions: { [STIX_EXT_OCTI]: { id, type: 'Report', extension_type: 'property-extension' } },
      },
      ...(type === 'update' ? { context: { patch: [], reverse_patch: [] } } : {}),
    } as unknown as StreamDataEvent,
  };
};

describe('Playbook manager: skipped events of a "Listen knowledge events" entry', () => {
  let playbookId = '';
  let greenMarkingStixId = '';
  let redMarkingStixId = '';

  beforeAll(async () => {
    vi.spyOn(entrepriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(entrepriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
    greenMarkingStixId = MARKING_TLP_GREEN;
    redMarkingStixId = MARKING_TLP_RED;
    const playbook = await playbookAdd(testContext, ADMIN_USER, { name: 'skipped-events-playbook' });
    playbookId = playbook.id;
    // An entry point node is the playbook start (playbookAddNode sets playbook_start)
    await playbookAddNode(testContext, ADMIN_USER, playbookId, {
      component_id: 'PLAYBOOK_INTERNAL_DATA_STREAM',
      name: 'entry',
      position: { x: 0, y: 0 },
      configuration: JSON.stringify({ create: true, update: true, delete: false, filters: ENTRY_FILTERS, canEnrollManually: false }),
    });
    // The manager reads the running playbooks only (cache platformRunningPlaybooks): start it
    await playbookEdit(testContext, ADMIN_USER, playbookId, [{ key: 'playbook_running', value: [true] }]);
    resetCacheForEntity(ENTITY_TYPE_PLAYBOOK);
  });

  afterAll(async () => {
    await playbookDelete(testContext, ADMIN_USER, playbookId);
    resetCacheForEntity(ENTITY_TYPE_PLAYBOOK);
    vi.restoreAllMocks();
  });

  it('records a filter mismatch and an event type the entry does not listen to', async () => {
    const mismatch = reportEvent('create', 'red report', [redMarkingStixId]);
    const deleted = reportEvent('delete', 'green report deleted', [greenMarkingStixId]);
    const started = reportEvent('create', 'green report', [greenMarkingStixId]);
    await playbookStreamHandler([mismatch, deleted, started]);
    const result = await queryAsAdminWithSuccess({ query: READ_SKIPPED, variables: { id: playbookId } });
    const rows = result.data?.playbook.skipped_events;
    const byEvent = new Map(rows.map((r: { event_id: string }) => [r.event_id, r]));
    expect(byEvent.get(mismatch.id)).toMatchObject({ reason: 'filter_mismatch', filter_key: 'objectMarking', filter_operator: 'eq' });
    expect(byEvent.get(deleted.id)).toMatchObject({ reason: 'event_type_disabled', filter_key: null });
    // The event that started the playbook is not a skip
    expect(byEvent.has(started.id)).toBe(false);
  });

  it('does not list an element to a reader without its marking', async () => {
    const red = reportEvent('update', 'red report for a restricted reader', [redMarkingStixId]);
    await playbookStreamHandler([red]);
    const adminRows = (await queryAsAdminWithSuccess({ query: READ_SKIPPED, variables: { id: playbookId } })).data?.playbook.skipped_events;
    expect(adminRows.some((r: { event_id: string }) => r.event_id === red.id)).toBe(true);
    // A reader with TLP:GREEN only and no bypass: the red row is filtered out, never its name or id
    const greenReader = {
      ...ADMIN_USER,
      capabilities: [{ name: 'KNOWLEDGE' }, { name: 'AUTOMATION' }],
      allowed_marking: ADMIN_USER.allowed_marking.filter((m) => m.standard_id === greenMarkingStixId),
    } as AuthUser;
    const readerRows = await findPlaybookSkippedEvents(testContext, greenReader, playbookId);
    expect(readerRows.some((r: { event_id: string; entity_id: string }) => r.event_id === red.id || r.entity_id === red.data.data.id)).toBe(false);
  });

  it('keeps the list bounded to the last events', async () => {
    const burst = Array.from({ length: PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH + 10 }, (_, i) => reportEvent('create', `red ${i}`, [redMarkingStixId]));
    await playbookStreamHandler(burst);
    const stored = await getPlaybookSkippedEvents(playbookId);
    expect(stored.length).toBe(PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH);
    // newest first
    expect(stored[0].event_id).toBe(burst[burst.length - 1].id);
  });

  it('handles a burst of 1,000 skipped events without a measurable slowdown', async () => {
    const BURST = 1000;
    const makeBurst = () => Array.from({ length: BURST }, (_, i) => reportEvent('create', `burst ${i}`, [redMarkingStixId]));
    // Warm up the caches and the filter resolution once
    await playbookStreamHandler(makeBurst().slice(0, 50));
    // Same burst with the Redis write replaced by a no-op: the cost of the handler alone
    const pushSpy = vi.spyOn(redis, 'redisPushPlaybookSkippedEvents').mockResolvedValue(undefined as never);
    const withoutStart = performance.now();
    await playbookStreamHandler(makeBurst());
    const withoutRecording = performance.now() - withoutStart;
    pushSpy.mockRestore();
    const withStart = performance.now();
    await playbookStreamHandler(makeBurst());
    const withRecording = performance.now() - withStart;
    // One Redis MULTI per playbook per batch: the recording adds a bounded cost, not one per event.
    // The margin absorbs the noise of a shared CI runner (50 ms or 20 %, whichever is larger).
    expect(withRecording - withoutRecording).toBeLessThan(Math.max(50, withoutRecording * 0.2));
    const stored = await getPlaybookSkippedEvents(playbookId);
    expect(stored.length).toBe(PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH);
  });
});
