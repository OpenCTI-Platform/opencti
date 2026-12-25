import { describe, expect, it } from 'vitest';
import { explainFilterGroup, testFilterGroup, type TesterFunction } from '../../../../src/utils/filtering/boolean-logic-engine';
import type { Filter, FilterGroup } from '../../../../src/generated/graphql';

// Minimal testers over a flat object: a filter matches when data[key] is one of its values (eq only).
const eqTester: TesterFunction = (data, filter) => filter.values.includes(data[filter.key[0]]);
const testers: Record<string, TesterFunction> = { entity_type: eqTester, workflow_id: eqTester, confidence: eqTester };

const filter = (key: string, values: string[]): Filter => ({ key: [key], values, operator: 'eq', mode: 'or' } as Filter);
const group = (mode: 'and' | 'or', filters: Filter[], filterGroups: FilterGroup[] = []): FilterGroup => ({ mode, filters, filterGroups } as FilterGroup);

describe('explainFilterGroup (opencti #21045)', () => {
  const data = { entity_type: 'Report', workflow_id: 'status-a', confidence: '50' };

  it('should match with an empty group, as testFilterGroup does', () => {
    expect(explainFilterGroup(data, group('and', []), testers)).toEqual({ matched: true });
  });

  it('should return the first false filter of an AND group', () => {
    const fg = group('and', [filter('entity_type', ['Report']), filter('workflow_id', ['status-b']), filter('confidence', ['10'])]);
    const explanation = explainFilterGroup(data, fg, testers);
    expect(explanation.matched).toBe(false);
    expect(!explanation.matched && explanation.filter?.key).toEqual(['workflow_id']);
  });

  it('should test the priority keys first in an AND group', () => {
    const fg = group('and', [filter('workflow_id', ['status-b']), filter('entity_type', ['Malware'])]);
    const explanation = explainFilterGroup(data, fg, testers, undefined, ['entity_type']);
    expect(!explanation.matched && explanation.filter?.key).toEqual(['entity_type']);
  });

  it('should return the culprit of a nested group', () => {
    const fg = group('and', [filter('entity_type', ['Report'])], [group('and', [filter('confidence', ['90'])])]);
    const explanation = explainFilterGroup(data, fg, testers);
    expect(!explanation.matched && explanation.filter?.key).toEqual(['confidence']);
  });

  it('should match an OR group as soon as one filter matches', () => {
    const fg = group('or', [filter('workflow_id', ['status-b']), filter('confidence', ['50'])]);
    expect(explainFilterGroup(data, fg, testers)).toEqual({ matched: true });
  });

  it('should return the first filter of an OR group where nothing matched', () => {
    const fg = group('or', [filter('workflow_id', ['status-b']), filter('confidence', ['10'])]);
    const explanation = explainFilterGroup(data, fg, testers);
    expect(!explanation.matched && explanation.filter?.key).toEqual(['workflow_id']);
  });

  it('should give the same truth value as testFilterGroup on every combination', () => {
    const values = [['Report'], ['Malware']];
    const statuses = [['status-a'], ['status-b']];
    const confidences = [['50'], ['10']];
    values.forEach((t) => statuses.forEach((s) => confidences.forEach((c) => {
      ['and', 'or'].forEach((mode) => {
        const fg = group(mode as 'and' | 'or', [filter('entity_type', t)], [group('or', [filter('workflow_id', s), filter('confidence', c)])]);
        expect(explainFilterGroup(data, fg, testers).matched).toBe(testFilterGroup(data, fg, testers));
      });
    })));
  });
});
