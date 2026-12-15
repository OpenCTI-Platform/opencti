import { describe, expect, it } from 'vitest';
import { rewriteMergedIdInJsonValue, rewriteMergedIdInJsonString } from '../../../../src/modules/merge/merge-json-remap';
import {
  USER_MERGE_FILTER_ACKNOWLEDGED_ROWS,
  USER_MERGE_FILTER_TARGETS,
  userMergeFilterCoveredRows,
  userMergeFilterFieldPaths,
} from '../../../../src/modules/userMerge/userMerge-filterTargets';
import { USER_MERGE_REGISTER } from '../../../../src/modules/userMerge/userMerge-register';
import { rewriteUserInPirCriteria } from '../../../../src/modules/userMerge/userMerge-filtersHandler';

interface PirRule { kind: string; relationship_side?: string; filters: string }
interface PirCriterion { id: string; name: string; weight: number; entity_types_to_flag: string[]; mode: string; rules: PirRule[] }

const SOURCE = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa';
const TARGET = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb';
const OTHER = 'cccccccc-3333-4333-8333-cccccccccccc';

const filterGroup = (values: unknown[], key = 'creator_id') => JSON.stringify({
  mode: 'and',
  filters: [{ key: [key], values, operator: 'eq', mode: 'or' }],
  filterGroups: [],
});

describe('userMerge filter remapping', () => {
  it('should rewrite the source id where it is a filter value', () => {
    const result = rewriteMergedIdInJsonString(filterGroup([SOURCE]), SOURCE, TARGET);
    expect(result.changed).toBe(true);
    expect(result.parsed).toBe(true);
    expect(result.counters).toEqual({ rewritten: 1, deduplicated: 0 });
    expect(JSON.parse(result.json).filters[0].values).toEqual([TARGET]);
  });

  it('should leave the other users of the same filter alone', () => {
    const result = rewriteMergedIdInJsonString(filterGroup([OTHER, SOURCE]), SOURCE, TARGET);
    expect(JSON.parse(result.json).filters[0].values).toEqual([OTHER, TARGET]);
  });

  // A filter naming both users must not end up holding the target id twice: computePirScore
  // divides by the sum of every criterion weight, and the UI keys its filter chips by value.
  it('should collapse the repetition the rewrite creates, whichever order the two ids are in', () => {
    const forward = rewriteMergedIdInJsonString(filterGroup([SOURCE, TARGET]), SOURCE, TARGET);
    expect(JSON.parse(forward.json).filters[0].values).toEqual([TARGET]);
    expect(forward.counters.deduplicated).toEqual(1);
    const backward = rewriteMergedIdInJsonString(filterGroup([TARGET, SOURCE]), SOURCE, TARGET);
    expect(JSON.parse(backward.json).filters[0].values).toEqual([TARGET]);
    expect(backward.counters.deduplicated).toEqual(1);
  });

  // A list touched by the merge comes out canonical: a repetition that predated the rewrite is
  // collapsed too, rather than leaving the list half-cleaned.
  it('should collapse a repetition that predated the rewrite', () => {
    const raw = filterGroup([TARGET, TARGET, SOURCE]);
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(JSON.parse(result.json).filters[0].values).toEqual([TARGET]);
    expect(result.counters.deduplicated).toEqual(2);
  });

  it('should leave a list it did not rewrite untouched, repetition included', () => {
    const raw = filterGroup([TARGET, TARGET]);
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(result.changed).toBe(false);
    expect(result.json).toEqual(raw);
  });

  it('should reach the values nested in a sub-group', () => {
    const raw = JSON.stringify({
      mode: 'and',
      filters: [],
      filterGroups: [{ mode: 'or', filters: [{ key: ['creator_id'], values: [SOURCE], operator: 'eq', mode: 'or' }], filterGroups: [] }],
    });
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(JSON.parse(result.json).filterGroups[0].filters[0].values).toEqual([TARGET]);
  });

  // regardingOf and dynamicFrom carry filter objects as values, not plain ids.
  it('should reach the values nested in a composite key', () => {
    const raw = filterGroup([{ key: 'creator_id', values: [SOURCE] }], 'regardingOf');
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(JSON.parse(result.json).filters[0].values[0].values).toEqual([TARGET]);
  });

  it('should say nothing changed when the id is absent', () => {
    const raw = filterGroup([OTHER]);
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(result).toEqual({ json: raw, changed: false, parsed: true, counters: { rewritten: 0, deduplicated: 0 } });
  });

  // A filter combining the user with a numeric or boolean criterion — confidence, score, revoked.
  it('should walk past a value that is neither a string nor a structure', () => {
    const raw = JSON.stringify({
      mode: 'and',
      filters: [
        { key: ['creator_id'], values: [SOURCE], operator: 'eq', mode: 'or' },
        { key: ['confidence'], values: [50, true, null], operator: 'gt', mode: 'or' },
      ],
      filterGroups: [],
    });
    const result = rewriteMergedIdInJsonString(raw, SOURCE, TARGET);
    expect(result.changed).toBe(true);
    const filters = JSON.parse(result.json).filters;
    expect(filters[0].values).toEqual([TARGET]);
    expect(filters[1].values).toEqual([50, true, null]);
  });

  // A playbook node configuration is serialized JSON inside the definition, and its filters are
  // serialized JSON inside the configuration: the id is three encodings deep.
  it('should reach an id held in serialized JSON nested in the payload', () => {
    const payload = JSON.stringify({ nodes: [{ configuration: JSON.stringify({ filters: filterGroup([SOURCE]) }) }] });
    const result = rewriteMergedIdInJsonString(payload, SOURCE, TARGET);
    expect(result).toMatchObject({ changed: true, parsed: true });
    expect(result.json).not.toContain(SOURCE);
    const configuration = JSON.parse(JSON.parse(result.json).nodes[0].configuration);
    expect(typeof configuration.filters).toEqual('string');
    expect(JSON.parse(configuration.filters).filters[0].values).toEqual([TARGET]);
  });

  it('should leave a nested string that holds the id but is not JSON', () => {
    const payload = JSON.stringify({ description: `{ see ${SOURCE}` });
    expect(rewriteMergedIdInJsonString(payload, SOURCE, TARGET)).toMatchObject({ changed: false, parsed: true });
  });

  it('should collapse two entries the rewrite made identical', () => {
    const payload = JSON.stringify({ members: [{ value: SOURCE }, { value: TARGET }, { value: OTHER }] });
    const result = rewriteMergedIdInJsonString(payload, SOURCE, TARGET);
    expect(JSON.parse(result.json).members).toEqual([{ value: TARGET }, { value: OTHER }]);
    expect(result.counters).toEqual({ rewritten: 1, deduplicated: 1 });
  });

  // The two are reported apart by the handler, because they call for opposite follow-ups.
  it('should tell an unreadable filter from one mentioning the id as free text', () => {
    const broken = rewriteMergedIdInJsonString(`{ not json ${SOURCE}`, SOURCE, TARGET);
    expect(broken).toMatchObject({ changed: false, parsed: false });
    const textual = rewriteMergedIdInJsonString(filterGroup([`created by ${SOURCE}`], 'name'), SOURCE, TARGET);
    expect(textual).toMatchObject({ changed: false, parsed: true });
  });

  it('should be a no-op on replay', () => {
    const once = rewriteMergedIdInJsonString(filterGroup([SOURCE]), SOURCE, TARGET);
    const twice = rewriteMergedIdInJsonString(once.json, SOURCE, TARGET);
    expect(twice.changed).toBe(false);
    expect(twice.json).toEqual(once.json);
  });

  it('should remap an already parsed filter group without serializing it', () => {
    const parsed = { mode: 'and', filters: [{ key: ['creator_id'], values: [SOURCE] }], filterGroups: [] };
    const result = rewriteMergedIdInJsonValue(parsed, SOURCE, TARGET);
    expect(result.changed).toBe(true);
    expect(result.payload.filters[0].values).toEqual([TARGET]);
  });
});

describe('userMerge PIR criteria remapping', () => {
  const target = USER_MERGE_FILTER_TARGETS.find((entry) => entry.shape === 'criteria-array')!;
  const candidateOf = (criteria: unknown[]) => ({ id: 'pir-1', index: 'opencti_internal_objects', source: { [target.path]: criteria } });

  /**
   * Build a stored criterion.
   *
   * @param id The id of the criterion.
   * @param rules The rules of the criterion.
   * @param weight The weight of the criterion.
   * @returns The criterion.
   */
  const criterionOf = (id: string, rules: PirRule[], weight = 1): PirCriterion => ({
    id,
    name: `Criterion ${id}`,
    weight,
    entity_types_to_flag: ['Malware'],
    mode: 'and',
    rules,
  });

  /**
   * Read the criteria written by a remapping.
   *
   * @param result The update the remapping returned.
   * @returns The criteria of the update.
   */
  const rulesOf = (result: unknown) => (result as { doc: Record<string, PirCriterion[]> }).doc[target.path];

  it('should remap the user id held by the filters of every rule, whatever its kind', () => {
    const criterion = criterionOf('c1', [
      { kind: 'entity', filters: filterGroup([SOURCE]) },
      { kind: 'relationship', relationship_side: 'from', filters: filterGroup([OTHER, SOURCE]) },
      { kind: 'container', filters: filterGroup([OTHER]) },
    ], 3);
    const result = rewriteUserInPirCriteria(candidateOf([criterion]), target, SOURCE, TARGET);
    expect(rulesOf(result)).toEqual([criterionOf('c1', [
      { kind: 'entity', filters: filterGroup([TARGET]) },
      { kind: 'relationship', relationship_side: 'from', filters: filterGroup([OTHER, TARGET]) },
      { kind: 'container', filters: filterGroup([OTHER]) },
    ], 3)]);
  });

  it('should keep the criteria that became identical, each with its own id', () => {
    const candidate = candidateOf([
      criterionOf('c1', [{ kind: 'entity', filters: filterGroup([SOURCE]) }], 2),
      criterionOf('c2', [{ kind: 'entity', filters: filterGroup([TARGET]) }], 5),
    ]);
    const criteria = rulesOf(rewriteUserInPirCriteria(candidate, target, SOURCE, TARGET));
    expect(criteria.map((criterion) => criterion.id)).toEqual(['c1', 'c2']);
    expect(criteria.map((criterion) => criterion.weight)).toEqual([2, 5]);
  });

  it('should keep the criteria that do not name the source untouched', () => {
    const untouched = criterionOf('c2', [{ kind: 'entity', filters: filterGroup([OTHER]) }], 5);
    const candidate = candidateOf([criterionOf('c1', [{ kind: 'entity', filters: filterGroup([SOURCE]) }]), untouched]);
    expect(rulesOf(rewriteUserInPirCriteria(candidate, target, SOURCE, TARGET))[1]).toEqual(untouched);
  });

  it('should report an unreadable rule filter instead of rewriting it', () => {
    const criterion = criterionOf('c1', [{ kind: 'entity', filters: `{ broken ${SOURCE}` }]);
    expect(rewriteUserInPirCriteria(candidateOf([criterion]), target, SOURCE, TARGET)).toEqual('unparsable');
  });

  it('should report a rule filter mentioning the id as free text instead of rewriting it', () => {
    const criterion = criterionOf('c1', [{ kind: 'entity', filters: filterGroup([`created by ${SOURCE}`], 'name') }]);
    expect(rewriteUserInPirCriteria(candidateOf([criterion]), target, SOURCE, TARGET)).toEqual('textual');
  });

  it('should keep a criterion without rules as it is', () => {
    const oldShape = {
      filters: filterGroup([SOURCE]),
      weight: 1,
    };
    const candidate = candidateOf([oldShape, criterionOf('c1', [{ kind: 'entity', filters: filterGroup([SOURCE]) }])]);
    const criteria = rulesOf(rewriteUserInPirCriteria(candidate, target, SOURCE, TARGET));
    expect(criteria[0]).toEqual(oldShape);
    expect(criteria[1]).toEqual(criterionOf('c1', [{ kind: 'entity', filters: filterGroup([TARGET]) }]));
  });

  it('should leave a PIR that does not name the source alone', () => {
    const criterion = criterionOf('c1', [{ kind: 'entity', filters: filterGroup([OTHER]) }]);
    expect(rewriteUserInPirCriteria(candidateOf([criterion]), target, SOURCE, TARGET)).toBeUndefined();
  });
});

describe('userMerge filter targets', () => {
  it('should name register rows that exist', () => {
    const known = USER_MERGE_REGISTER.map((row) => row.id);
    userMergeFilterCoveredRows().forEach((rowId) => expect(known).toContain(rowId));
  });

  it('should claim each row once', () => {
    const claimed = userMergeFilterCoveredRows();
    expect(claimed.length).toEqual(USER_MERGE_FILTER_TARGETS.length + USER_MERGE_FILTER_ACKNOWLEDGED_ROWS.length);
  });

  // Two entity types can hold a field of the same name, and the disjointness check compares
  // the declared paths literally.
  it('should qualify the written paths by entity type', () => {
    userMergeFilterFieldPaths().forEach((path) => expect(path).toContain('.'));
    expect(userMergeFilterFieldPaths()).toContain('Pir.pir_criteria');
  });

  it('should give a reason for every row it claims without writing', () => {
    USER_MERGE_FILTER_ACKNOWLEDGED_ROWS.forEach((row) => expect(row.reason.length).toBeGreaterThan(0));
  });
});
