import { describe, expect, it } from 'vitest';
import { describeSkipReason, PlaybookSkippedEventItem } from './PlaybookSkippedEvents';

// Identity translation that renders the values, so the sentence chosen and its values are both checked
const t = (key: string, options?: { values?: Record<string, string> }) => Object.entries(options?.values ?? {})
  .reduce((text, [name, value]) => text.replace(`{${name}}`, value), key);

const base: PlaybookSkippedEventItem = {
  event_id: '1765463000000-0',
  event_date: '2026-12-11T14:00:00.000Z',
  event_type: 'update',
  entity_id: 'report--1',
  entity_type: 'Report',
  entity_name: 'Weekly report',
  reason: 'filter_mismatch',
  filter_key: 'objectMarking',
  filter_operator: 'not_has_changed',
};

describe('describeSkipReason (opencti #21045)', () => {
  it('names the entry filter and its operator on a filter mismatch', () => {
    expect(describeSkipReason(t, base)).toBe('Entry filter objectMarking (not_has_changed) was false');
  });

  it('names the event type the entry does not listen to', () => {
    expect(describeSkipReason(t, { ...base, reason: 'event_type_disabled', event_type: 'delete' }))
      .toBe('The entry does not listen to delete events');
  });

  it('says the playbook cannot access the element', () => {
    expect(describeSkipReason(t, { ...base, reason: 'access_denied' })).toBe('The playbook cannot access this element');
  });

  it('falls back to a generic sentence without a filter key', () => {
    expect(describeSkipReason(t, { ...base, filter_key: null })).toBe('The entry filters were false');
  });
});
