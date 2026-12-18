import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildCustomFieldStixFilterTester, flattenCustomFieldValuesForStix } from '../../../../src/modules/customField/custom-field-stix-utils';
import type { BasicStoreEntityCustomFieldDefinition, CustomFieldValue } from '../../../../src/modules/customField/custom-field-types';
import { buildFilterEventContext } from '../../../../src/manager/playbookManager/playbookManagerUtils';
import { testFilterGroup } from '../../../../src/utils/filtering/boolean-logic-engine';
import { FilterMode, FilterOperator } from '../../../../src/generated/graphql';
import type { FilterGroup } from '../../../../src/generated/graphql';
import { STIX_EXT_OCTI } from '../../../../src/types/stix-2-1-extensions';

// Filters on custom fields in playbooks (Listen knowledge events), triggers and live streams,
// tested on the update events of the scenario of https://github.com/OpenCTI-Platform/opencti/issues/20761

const REVIEW_DATE = 'x_opencti_cf_review_date';
const REVIEW_NOTE = 'x_opencti_cf_review_note';

const definition = (name: string, field_type: string) => ({ id: `${name}-id`, name, field_type }) as unknown as BasicStoreEntityCustomFieldDefinition;
const testers = {
  [REVIEW_DATE]: buildCustomFieldStixFilterTester(definition(REVIEW_DATE, 'date')),
  [REVIEW_NOTE]: buildCustomFieldStixFilterTester(definition(REVIEW_NOTE, 'string')),
};

const filterGroup = (key: string, operator: FilterOperator, values: string[] = []): FilterGroup => ({
  mode: FilterMode.And,
  filters: [{ key: [key], operator, values, mode: FilterMode.Or }],
  filterGroups: [],
});
const FILTERS: Record<string, FilterGroup> = {
  A: filterGroup(REVIEW_DATE, FilterOperator.Gt, ['2026-01-01T00:00:00.000Z']),
  B: filterGroup(REVIEW_DATE, FilterOperator.Gt, ['now-7d']),
  C: filterGroup(REVIEW_DATE, FilterOperator.Within, ['now-7d', 'now']),
  D: filterGroup(REVIEW_DATE, FilterOperator.HasChanged),
  E: filterGroup(REVIEW_DATE, FilterOperator.Nil),
  F: filterGroup(REVIEW_DATE, FilterOperator.NotNil),
  G: filterGroup(REVIEW_NOTE, FilterOperator.HasChanged),
};

const value = (field_name: string, v: Partial<CustomFieldValue>): CustomFieldValue => ({ field_id: `${field_name}-id`, field_name, ...v });
const reportStix = (customFieldValues: CustomFieldValue[]) => ({
  type: 'report',
  extensions: { [STIX_EXT_OCTI]: flattenCustomFieldValuesForStix(customFieldValues) },
});
const updateEvent = (changes: any[]) => ({ type: 'update', context: { changes } }) as any;
const customFieldChange = (added: CustomFieldValue[], removed: CustomFieldValue[]) => ({
  field: 'Report--custom_field_values',
  changes_added: added.map((v) => ({ raw: JSON.stringify(v) })),
  changes_removed: removed.map((v) => ({ raw: JSON.stringify(v) })),
});

const RECENT_DATE = value(REVIEW_DATE, { date_value: '2026-12-05T00:00:00.000Z' });
const TODAY_DATE = value(REVIEW_DATE, { date_value: '2026-12-07T00:00:00.000Z' });
const NOTE = value(REVIEW_NOTE, { string_value: 'to review' });
const NEW_NOTE = value(REVIEW_NOTE, { string_value: 'reviewed' });

const SCENARIO = [
  {
    action: '1. recent report, edit description',
    stix: reportStix([RECENT_DATE, NOTE]),
    event: updateEvent([{ field: 'Report--description' }]),
    expected: { A: true, B: true, C: true, D: false, E: false, F: true, G: false },
  },
  {
    action: '2. same report, review date set to today',
    stix: reportStix([TODAY_DATE, NOTE]),
    event: updateEvent([customFieldChange([TODAY_DATE], [RECENT_DATE])]),
    expected: { A: true, B: true, C: true, D: true, E: false, F: true, G: false },
  },
  {
    action: '3. same report, edit review note',
    stix: reportStix([TODAY_DATE, NEW_NOTE]),
    event: updateEvent([customFieldChange([NEW_NOTE], [NOTE])]),
    expected: { A: true, B: true, C: true, D: false, E: false, F: true, G: true },
  },
  {
    action: '4. report without review date, edit description',
    stix: reportStix([]),
    event: updateEvent([{ field: 'Report--description' }]),
    expected: { A: false, B: false, C: false, D: false, E: true, F: false, G: false },
  },
];

describe('Stix filters on custom fields, tested on update events', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-07T10:00:00.000Z'));
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each(SCENARIO)('$action', ({ stix, event, expected }) => {
    const eventContext = buildFilterEventContext(event);
    const result = Object.fromEntries(Object.entries(FILTERS).map(([name, group]) => [name, testFilterGroup(stix, group, testers, eventContext)]));
    expect(result).toEqual(expected);
  });
});
