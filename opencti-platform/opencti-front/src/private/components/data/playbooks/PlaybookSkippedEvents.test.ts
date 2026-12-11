import { describe, expect, it } from 'vitest';
import { describeSkipReason, PlaybookSkippedEventItem } from './PlaybookSkippedEvents';
import { filterOperatorLabel } from '../../../../components/filters/fields/filterOperatorLabels';

// Translation that marks every translated key and renders the values, so the sentence chosen, its values and the
// fact that each value went through the translation are all checked
const t = (key: string, options?: { values?: Record<string, string> }) => Object.entries(options?.values ?? {})
  .reduce((text, [name, value]) => text.replace(`{${name}}`, value), `[${key}]`);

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
  it('names the entry filter by its translated label and operator, never the raw key or code', () => {
    expect(describeSkipReason(t, base, 'Marking'))
      .toBe('[Entry filter [Marking] ([Has not changed]) was false]');
  });

  it('translates the comparison operators the user sees in the filter editor', () => {
    expect(describeSkipReason(t, { ...base, filter_key: 'confidence', filter_operator: 'gte' }, 'Confidence'))
      .toBe('[Entry filter [Confidence] ([Greater than/ Equals]) was false]');
  });

  it('falls back to the translated key when the filter definition is unknown', () => {
    expect(describeSkipReason(t, { ...base, filter_operator: null }))
      .toBe('[Entry filter [objectMarking] ([Equals]) was false]');
  });

  it('names the event type the entry does not listen to by its label', () => {
    expect(describeSkipReason(t, { ...base, reason: 'event_type_disabled', event_type: 'delete' }))
      .toBe('[The entry does not listen to [Deletion] events]');
  });

  it('says the playbook cannot access the element', () => {
    expect(describeSkipReason(t, { ...base, reason: 'access_denied' })).toBe('[The playbook cannot access this element]');
  });

  it('falls back to a generic sentence without a filter key', () => {
    expect(describeSkipReason(t, { ...base, filter_key: null })).toBe('[The entry filters were false]');
  });
});

describe('filterOperatorLabel', () => {
  it('reads the label of a known operator and keeps an unknown code', () => {
    expect(filterOperatorLabel('not_has_changed')).toBe('Has not changed');
    expect(filterOperatorLabel('custom_op')).toBe('custom_op');
  });
});
