import { describe, expect, it } from 'vitest';
import type { PirScoringRuleInput } from './__generated__/PirCreationMutation.graphql';
import {
  choose,
  emptyScoringRule,
  hopOptions,
  inputToScoringRule,
  intermediateTypes,
  isScoringConditionComplete,
  isScoringRuleComplete,
  parseScoringPoints,
  type PirRelationMapping,
  type PirScoringRuleFormData,
  scoringRulePhrase,
  scoringRuleSentence,
  scoringRuleToInput,
  secondHopOptions,
  staleScoringRules,
} from './pir-scoring-rules';

const RELATIONS: Record<string, string[]> = {
  Malware_Sector: ['targets'],
  Malware_Region: ['targets'],
  'Intrusion-Set_Sector': ['targets'],
  'Intrusion-Set_Region': ['targets', 'originates-from'],
  'Intrusion-Set_Malware': ['uses'],
  'Malware_Attack-Pattern': ['uses'],
  'Intrusion-Set_Attack-Pattern': ['uses'],
  Malware_Malware: ['related-to'],
};
const mapping: PirRelationMapping = (from, to) => RELATIONS[`${from}_${to}`] ?? [];
const TYPES = ['Malware', 'Intrusion-Set', 'Sector', 'Region', 'Attack-Pattern'];
const europe = { value: 'europe-id', label: 'Europe', type: 'Region' };
const financial = { value: 'financial-id', label: 'Financial services', type: 'Sector' };

const linked = (patch: Partial<PirScoringRuleFormData>): PirScoringRuleFormData => ({
  ...emptyScoringRule(),
  id: 'b1',
  points: 15,
  kind: 'linked',
  ...patch,
});

// Translates like the platform does: the verb keys read as their phrase, the values fill the template.
const t = (text: string, options?: { values: Record<string, string | number> }) => {
  const base = text.startsWith('pir_verb_') ? text.slice('pir_verb_'.length) : text;
  return Object.entries(options?.values ?? {}).reduce((result, [key, value]) => result.replace(`{${key}}`, String(value)), base);
};
const TYPE_LABELS: Record<string, string> = { 'Intrusion-Set': 'Intrusion set', Malware: 'Malware', Region: 'Region' };
const typeLabel = (type: string) => TYPE_LABELS[type] ?? type;

describe('hop options', () => {
  it('reads each relationship from the flagged entity side, both ways', () => {
    const values = hopOptions(['Malware'], TYPES, mapping).map((o) => o.value);
    expect(values).toEqual(expect.arrayContaining(['uses|outgoing', 'uses|incoming', 'targets|outgoing', 'related-to|outgoing']));
    expect(values).not.toContain('related-to|incoming');
    expect(hopOptions(['Malware'], TYPES, mapping).find((o) => o.value === 'uses|incoming')?.endTypes).toEqual(['Intrusion-Set']);
  });
  it('offers only what every flagged type has when the rule applies to any of them', () => {
    const options = hopOptions(['Malware', 'Intrusion-Set'], TYPES, mapping);
    expect(options.find((o) => o.value === 'targets|outgoing')?.endTypes).toEqual(['Sector', 'Region']);
    expect(options.map((o) => o.value)).not.toContain('originates-from|outgoing');
  });
  it('follows the second relationship outward only, from types that have one', () => {
    expect(secondHopOptions('Intrusion-Set', TYPES, mapping).every((o) => o.dir === 'outgoing')).toBe(true);
    const usedBy = hopOptions(['Malware'], TYPES, mapping).find((o) => o.value === 'uses|incoming');
    expect(intermediateTypes(usedBy, TYPES, mapping)).toEqual(['Intrusion-Set']);
  });
});

describe('choices', () => {
  it('clears the choices after the one changed', () => {
    const full = linked({ hops: 'two', rel1: 'uses', dir1: 'incoming', bi1: true, inter: 'Intrusion-Set', rel2: 'targets', ends: [europe] });
    expect(choose(full, 'first', { rel1: 'targets', dir1: 'outgoing' })).toMatchObject({ rel1: 'targets', bi1: false, inter: null, rel2: null, ends: [] });
    expect(choose(full, 'appliesTo', { appliesTo: 'Malware' })).toMatchObject({ kind: null, hops: null, rel1: null, ends: [] });
  });
  it('is complete once the path ends on chosen entities', () => {
    expect(isScoringRuleComplete(linked({ hops: 'direct', rel1: 'targets', dir1: 'outgoing' }))).toBe(false);
    expect(isScoringRuleComplete(linked({ hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] }))).toBe(true);
    expect(isScoringRuleComplete(linked({ hops: 'two', rel1: 'uses', dir1: 'incoming', ends: [europe] }))).toBe(false);
    expect(isScoringRuleComplete(linked({ points: 0, hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] }))).toBe(false);
  });
  it('needs filters for a property', () => {
    expect(isScoringRuleComplete({ ...emptyScoringRule(), kind: 'property' })).toBe(false);
    expect(isScoringRuleComplete({
      ...emptyScoringRule(),
      kind: 'property',
      filters: { mode: 'and', filters: [{ key: 'x_opencti_cisa_kev', values: ['true'], operator: 'eq', mode: 'or' }], filterGroups: [] },
    })).toBe(true);
  });
});

describe('scoring rule to input', () => {
  it('sends a property as filters', () => {
    const input = scoringRuleToInput({
      ...emptyScoringRule(),
      id: 'p1',
      points: 5,
      appliesTo: 'Malware',
      kind: 'property',
      filters: { id: 'g', mode: 'and', filters: [{ id: 'f', key: 'x_opencti_cisa_kev', values: ['true'], operator: 'eq', mode: 'or' }], filterGroups: [] },
    });
    expect(input).toEqual({
      id: 'p1',
      points: 5,
      applies_to_type: 'Malware',
      condition: {
        kind: 'property',
        filters: { mode: 'and', filters: [{ key: ['x_opencti_cisa_kev'], values: ['true'], operator: 'eq', mode: 'or' }], filterGroups: [] },
      },
    });
  });
  it('sends a direct link with the side of the flagged entity and the internal ids of the chosen entities', () => {
    expect(scoringRuleToInput(linked({ hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] })).condition)
      .toEqual({ kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['europe-id'] });
    expect(scoringRuleToInput(linked({ hops: 'direct', rel1: 'uses', dir1: 'incoming', ends: [europe] })).condition.direction).toBe('to');
    expect(scoringRuleToInput(linked({ hops: 'direct', rel1: 'uses', dir1: 'incoming', bi1: true, ends: [europe] })).condition.direction).toBe('either');
  });
  it('sends a path through an entity', () => {
    expect(scoringRuleToInput(linked({ hops: 'two', rel1: 'uses', dir1: 'incoming', inter: 'Intrusion-Set', rel2: 'targets', ends: [europe] })))
      .toEqual({
        id: 'b1',
        points: 15,
        applies_to_type: null,
        condition: {
          kind: 'path',
          relationship_type: 'uses',
          direction: 'to',
          intermediate_type: 'Intrusion-Set',
          second_relationship_type: 'targets',
          target_ids: ['europe-id'],
        },
      });
  });
});

describe('input to scoring rule', () => {
  const inputs: PirScoringRuleInput[] = [
    {
      id: 'p1',
      points: 5,
      applies_to_type: 'Malware',
      condition: {
        kind: 'property',
        filters: { mode: 'and', filters: [{ key: ['x_opencti_cisa_kev'], values: ['true'], operator: 'eq', mode: 'or' }], filterGroups: [] },
      },
    },
    { id: 'l1', points: 10, applies_to_type: null, condition: { kind: 'link', relationship_type: 'targets', direction: 'from', target_ids: ['europe-id'] } },
    { id: 'l2', points: -3, applies_to_type: null, condition: { kind: 'link', relationship_type: 'uses', direction: 'to', target_ids: ['a', 'b'] } },
    { id: 'l3', points: 2, applies_to_type: 'Intrusion-Set', condition: { kind: 'link', relationship_type: 'uses', direction: 'either', target_ids: ['a'] } },
    {
      id: 'p2',
      points: 20,
      applies_to_type: 'Malware',
      condition: {
        kind: 'path',
        relationship_type: 'uses',
        direction: 'to',
        intermediate_type: 'Intrusion-Set',
        second_relationship_type: 'targets',
        target_ids: ['europe-id'],
      },
    },
  ];
  it.each(inputs)('round-trips the $condition.kind rule $id', (input) => {
    expect(scoringRuleToInput(inputToScoringRule(input))).toEqual(input);
  });
  it('reads stored filters (a JSON string) back', () => {
    const rule = inputToScoringRule({
      id: 'p1',
      points: 5,
      applies_to_type: null,
      condition: { kind: 'property', filters: JSON.stringify({ mode: 'and', filters: [{ key: ['x_opencti_cisa_kev'], values: ['true'], operator: 'eq', mode: 'or' }], filterGroups: [] }) },
    });
    expect(rule.kind).toBe('property');
    expect(rule.filters?.filters[0].key).toBe('x_opencti_cisa_kev');
  });
  it('names the chosen entities it knows', () => {
    const rule = inputToScoringRule(inputs[1], { 'europe-id': { label: 'Europe', type: 'Region' } });
    expect(rule).toMatchObject({ kind: 'linked', hops: 'direct', rel1: 'targets', dir1: 'outgoing', bi1: false, ends: [europe] });
  });
});

describe('scoring rule sentence', () => {
  it('reads a direct link', () => {
    const rule = linked({ points: 10, appliesTo: 'Intrusion-Set', hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [financial] });
    expect(scoringRuleSentence(rule, t, typeLabel)).toBe('Adjusts the weighting by 10 for each intrusion set that targets Financial services');
  });
  it('reads any flagged entity, a path and several entities', () => {
    const rule = linked({ points: -5, hops: 'two', rel1: 'uses', dir1: 'incoming', inter: 'Intrusion-Set', rel2: 'targets', ends: [europe, financial] });
    expect(scoringRuleSentence(rule, t, typeLabel))
      .toBe('Adjusts the weighting by -5 for each flagged entity that is used by an intrusion set that targets Europe or Financial services');
  });
  it('reads both directions of a relationship', () => {
    const rule = linked({ points: 3, appliesTo: 'Malware', hops: 'direct', rel1: 'uses', dir1: 'outgoing', bi1: true, ends: [europe] });
    expect(scoringRuleSentence(rule, t, typeLabel)).toBe('Adjusts the weighting by 3 for each malware that uses or is used by Europe');
  });
  it('reads a property with its summary', () => {
    const rule = { ...emptyScoringRule(), points: 4, appliesTo: 'Malware', kind: 'property' as const };
    expect(scoringRuleSentence(rule, t, typeLabel, () => 'CISA KEV: true')).toBe('Adjusts the weighting by 4 for each malware that has CISA KEV: true');
  });
  it('reads the entity a rule matches, without its points, for the explanation of a match', () => {
    const rule = linked({ points: -5, hops: 'two', rel1: 'uses', dir1: 'incoming', inter: 'Intrusion-Set', rel2: 'targets', ends: [europe, financial] });
    expect(scoringRulePhrase(rule, t, typeLabel)).toBe('Flagged entity that is used by an intrusion set that targets Europe or Financial services');
    const malware = { ...emptyScoringRule(), points: 4, appliesTo: 'Malware', kind: 'property' as const };
    expect(scoringRulePhrase(malware, t, typeLabel, () => 'CISA KEV: true')).toBe('Malware that has CISA KEV: true');
  });
});

describe('stale scoring rules', () => {
  const targetsEurope = linked({ id: 'r-any', appliesTo: null, hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] });
  const malwareOnly = linked({ id: 'r-malware', appliesTo: 'Malware', hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] });
  const intrusionOrigin = linked({ id: 'r-origin', appliesTo: null, hops: 'direct', rel1: 'originates-from', dir1: 'outgoing', ends: [europe] });
  const property = { ...emptyScoringRule(), id: 'r-property', appliesTo: 'Malware', kind: 'property' as const };

  it('finds nothing while the rules still apply', () => {
    expect(staleScoringRules([{ id: 'c1', scoring_rules: [targetsEurope, malwareOnly, property] }], ['Malware', 'Intrusion-Set'], TYPES, mapping)).toEqual({});
  });
  it('finds the rules applying to a type no longer flagged', () => {
    expect(staleScoringRules([{ id: 'c1', scoring_rules: [targetsEurope, malwareOnly, property] }], ['Intrusion-Set'], TYPES, mapping))
      .toEqual({ c1: ['r-malware', 'r-property'] });
  });
  it('finds the rules for any flagged entity whose relationship a flagged type no longer has', () => {
    const items = [{ id: 'c1', scoring_rules: [intrusionOrigin, targetsEurope] }, { id: 'c2', scoring_rules: [] }];
    expect(staleScoringRules(items, ['Intrusion-Set'], TYPES, mapping)).toEqual({});
    expect(staleScoringRules(items, ['Intrusion-Set', 'Malware'], TYPES, mapping)).toEqual({ c1: ['r-origin'] });
  });
  it('finds a path whose type in between or second relationship no longer follows', () => {
    const path = linked({ id: 'r-path', appliesTo: 'Malware', hops: 'two', rel1: 'uses', dir1: 'incoming', inter: 'Intrusion-Set', rel2: 'originates-from', ends: [europe] });
    expect(staleScoringRules([{ id: 'c1', scoring_rules: [path] }], ['Malware'], TYPES, mapping)).toEqual({});
    expect(staleScoringRules([{ id: 'c1', scoring_rules: [{ ...path, rel2: 'related-to' }] }], ['Malware'], TYPES, mapping)).toEqual({ c1: ['r-path'] });
  });
});

describe('points', () => {
  it('reads a whole number other than 0 only', () => {
    expect(['10', '-5', ' 3 '].map(parseScoringPoints)).toEqual([10, -5, 3]);
    expect(['', '-', '0', '1.5', 'a'].map(parseScoringPoints)).toEqual([null, null, null, null, null]);
  });
  it('tells a complete condition whatever the points', () => {
    expect(isScoringConditionComplete(linked({ points: 0, hops: 'direct', rel1: 'targets', dir1: 'outgoing', ends: [europe] }))).toBe(true);
  });
});
