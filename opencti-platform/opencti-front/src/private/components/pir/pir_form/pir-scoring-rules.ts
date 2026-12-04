/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

// A scoring rule of a criterion: the weighting of the entities the criterion flags changes by some points when they
// also have a property (filters) or are linked to chosen entities, directly or through one entity in between.
// Pure data and conversions: the words are English keys, translated by the caller.
import { v4 as uuid } from 'uuid';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { deserializeFilterGroupForFrontend, isFilterGroupNotEmpty, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import type { PirScoringDirection, PirScoringRuleInput } from './__generated__/PirCreationMutation.graphql';

export type PirHops = 'direct' | 'two';
// outgoing: the flagged entity is the source of the relationship.
export type PirHopDirection = 'outgoing' | 'incoming';

// An entity a link ends at: its internal id, its name and its type.
export interface PirScoringTarget {
  value: string;
  label: string;
  type: string;
}

export interface PirScoringRuleFormData {
  id: string;
  points: number;
  // One of the flagged types; null: any of them.
  appliesTo: string | null;
  kind: 'property' | 'linked' | null;
  filters: FilterGroup | null;
  hops: PirHops | null;
  rel1: string | null;
  dir1: PirHopDirection | null;
  // The first relationship counts in either direction.
  bi1: boolean;
  // The type of the entity in between.
  inter: string | null;
  // From the entity in between to the end.
  rel2: string | null;
  ends: PirScoringTarget[];
}

type Translate = (text: string, options?: { values: Record<string, string | number> }) => string;

// How a relationship reads from each of its ends: "the malware uses …" (outgoing), "the malware is used by …" (incoming).
export const PIR_VERB_PHRASES: Record<string, { outgoing: string; incoming: string }> = {
  uses: { outgoing: 'uses', incoming: 'is used by' },
  targets: { outgoing: 'targets', incoming: 'is targeted by' },
  'originates-from': { outgoing: 'originates from', incoming: 'is the origin of' },
  exploits: { outgoing: 'exploits', incoming: 'is exploited by' },
  indicates: { outgoing: 'indicates', incoming: 'is indicated by' },
  'variant-of': { outgoing: 'is a variant of', incoming: 'has as a variant' },
  'related-to': { outgoing: 'is related to', incoming: 'is related to' },
  'attributed-to': { outgoing: 'is attributed to', incoming: 'has attributed to it' },
  has: { outgoing: 'has', incoming: 'is present in' },
  delivers: { outgoing: 'delivers', incoming: 'is delivered by' },
  drops: { outgoing: 'drops', incoming: 'is dropped by' },
  'located-at': { outgoing: 'is located in', incoming: 'is the location of' },
  'part-of': { outgoing: 'is part of', incoming: 'includes' },
  'communicates-with': { outgoing: 'communicates with', incoming: 'is contacted by' },
  compromises: { outgoing: 'compromises', incoming: 'is compromised by' },
  impersonates: { outgoing: 'impersonates', incoming: 'is impersonated by' },
  mitigates: { outgoing: 'mitigates', incoming: 'is mitigated by' },
  remediates: { outgoing: 'remediates', incoming: 'is remediated by' },
  'belongs-to': { outgoing: 'belongs to', incoming: 'has as a member' },
  'derived-from': { outgoing: 'is derived from', incoming: 'is the source of' },
  'authored-by': { outgoing: 'is authored by', incoming: 'is the author of' },
  hosts: { outgoing: 'hosts', incoming: 'is hosted by' },
  owns: { outgoing: 'owns', incoming: 'is owned by' },
  'beacons-to': { outgoing: 'beacons to', incoming: 'receives beacons from' },
  downloads: { outgoing: 'downloads', incoming: 'is downloaded by' },
};

// Read the same both ways: always matched in either direction, offered once.
const SYMMETRIC_RELATIONSHIPS = ['related-to'];
const HOP_RELATIONSHIPS = Object.keys(PIR_VERB_PHRASES);

const verbPhrase = (rel: string, dir: PirHopDirection) => PIR_VERB_PHRASES[rel]?.[dir] ?? rel;
// The translation keys of the phrases: their own keys, as some phrases ("targets") already name other things.
export const verbKey = (rel: string, dir: PirHopDirection) => `pir_verb_${verbPhrase(rel, dir)}`;
export const inverseKey = (rel: string, dir: PirHopDirection) => verbKey(rel, dir === 'outgoing' ? 'incoming' : 'outgoing');
export const isSymmetric = (rel: string | null) => !!rel && SYMMETRIC_RELATIONSHIPS.includes(rel);

// The relationship types the platform allows from one entity type to another.
export type PirRelationMapping = (from: string, to: string) => readonly string[];

export interface PirHopOption {
  // `${rel}|${dir}`
  value: string;
  rel: string;
  dir: PirHopDirection;
  endTypes: string[];
}

export const hopValue = (rel: string, dir: PirHopDirection) => `${rel}|${dir}`;

/**
 * The relationships every one of the source types has, read from their side, with the types they lead to. With
 * several source types (any flagged type), only what all of them have: a rule never silently misses a type.
 *
 * @param sources The types the relationship starts from.
 * @param allTypes The entity types of the platform.
 * @param mapping The relationships the platform allows between two types.
 * @param directions The readings offered.
 * @returns The options.
 */
export const hopOptions = (
  sources: string[],
  allTypes: string[],
  mapping: PirRelationMapping,
  directions: PirHopDirection[] = ['outgoing', 'incoming'],
): PirHopOption[] => {
  if (sources.length === 0) return [];
  return HOP_RELATIONSHIPS.flatMap((rel) => directions
    .filter((dir) => !(isSymmetric(rel) && dir === 'incoming'))
    .map((dir) => ({
      value: hopValue(rel, dir),
      rel,
      dir,
      endTypes: allTypes.filter((type) => sources.every((source) => (dir === 'outgoing' ? mapping(source, type) : mapping(type, source)).includes(rel))),
    })))
    .filter((option) => option.endTypes.length > 0);
};

/**
 * The second relationship of a path: always outgoing from the entity in between.
 */
export const secondHopOptions = (inter: string, allTypes: string[], mapping: PirRelationMapping) => hopOptions([inter], allTypes, mapping, ['outgoing']);

/**
 * The types the first relationship leads to that have a second relationship of their own.
 */
export const intermediateTypes = (first: PirHopOption | undefined, allTypes: string[], mapping: PirRelationMapping) => (first
  ? first.endTypes.filter((type) => secondHopOptions(type, allTypes, mapping).length > 0)
  : []);

export const emptyScoringRule = (): PirScoringRuleFormData => ({
  id: uuid(),
  points: 10,
  appliesTo: null,
  kind: null,
  filters: null,
  hops: null,
  rel1: null,
  dir1: null,
  bi1: false,
  inter: null,
  rel2: null,
  ends: [],
});

// A choice clears the ones after it.
const ORDER = ['appliesTo', 'kind', 'hops', 'first', 'inter', 'rel2'] as const;
export type PirScoringRuleStep = typeof ORDER[number];

/**
 * Applies a choice of the editor, clearing the choices that follow it.
 *
 * @param rule The rule.
 * @param step The choice made.
 * @param patch The values chosen.
 * @returns The rule.
 */
export const choose = (rule: PirScoringRuleFormData, step: PirScoringRuleStep, patch: Partial<PirScoringRuleFormData>): PirScoringRuleFormData => {
  const later = ORDER.slice(ORDER.indexOf(step) + 1) as readonly string[];
  const cleared: Partial<PirScoringRuleFormData> = { ends: [] };
  if (later.includes('kind')) cleared.kind = null;
  if (later.includes('kind') || step === 'kind') cleared.filters = null;
  if (later.includes('hops')) cleared.hops = null;
  if (later.includes('first')) Object.assign(cleared, { rel1: null, dir1: null });
  if (later.includes('first') || step === 'first') cleared.bi1 = false;
  if (later.includes('inter')) cleared.inter = null;
  if (later.includes('rel2')) cleared.rel2 = null;
  return { ...rule, ...cleared, ...patch };
};

export const firstHopBothWays = (rule: PirScoringRuleFormData) => rule.bi1 || isSymmetric(rule.rel1);

/**
 * Tells if the rule can be saved: points other than 0, and a full condition.
 *
 * @param rule The rule.
 * @returns True when complete.
 */
export const isScoringRuleComplete = (rule: PirScoringRuleFormData): boolean => {
  if (!Number.isInteger(rule.points) || rule.points === 0) return false;
  if (rule.kind === 'property') return isFilterGroupNotEmpty(rule.filters);
  if (rule.kind !== 'linked' || !rule.rel1 || !rule.dir1 || rule.ends.length === 0) return false;
  return rule.hops === 'direct' || (rule.hops === 'two' && !!rule.inter && !!rule.rel2);
};

/**
 * The side of the flagged entity the API reads: the source (from), the target (to), or either.
 */
const toDirection = (rule: PirScoringRuleFormData): PirScoringDirection => {
  if (firstHopBothWays(rule)) return 'either';
  return rule.dir1 === 'outgoing' ? 'from' : 'to';
};

/**
 * Converts a scoring rule of the form to the API input. A direct link is a link condition, a link through an entity a
 * path condition; the chosen entities go as their internal ids.
 *
 * @param rule The rule of the form.
 * @returns The scoring rule input of the API.
 */
export const scoringRuleToInput = (rule: PirScoringRuleFormData): PirScoringRuleInput => {
  const base = { id: rule.id, points: rule.points, applies_to_type: rule.appliesTo };
  if (rule.kind === 'property') {
    return { ...base, condition: { kind: 'property', filters: normalizeFilterGroupForBackend(rule.filters) } };
  }
  const link = {
    relationship_type: rule.rel1,
    direction: toDirection(rule),
    target_ids: rule.ends.map(({ value }) => value),
  };
  if (rule.hops === 'two') {
    return {
      ...base,
      condition: {
        kind: 'path',
        relationship_type: link.relationship_type,
        direction: link.direction,
        intermediate_type: rule.inter,
        second_relationship_type: rule.rel2,
        target_ids: link.target_ids,
      },
    };
  }
  return { ...base, condition: { kind: 'link', ...link } };
};

// A scoring rule as stored (filters as a JSON string) or as sent to the API (filters as an object).
export interface PirScoringRuleData {
  readonly id?: string | null;
  readonly points: number;
  readonly applies_to_type?: string | null;
  readonly condition: {
    readonly kind: string;
    readonly filters?: unknown;
    readonly relationship_type?: string | null;
    readonly direction?: string | null;
    readonly intermediate_type?: string | null;
    readonly second_relationship_type?: string | null;
    readonly target_ids?: readonly string[] | null;
  };
}

/**
 * Converts a stored scoring rule, or a scoring rule input, back to the form.
 *
 * @param data The scoring rule.
 * @param targets The names and types of the chosen entities by id; an unknown entity is named by its id.
 * @returns The rule of the form.
 */
export const inputToScoringRule = (
  data: PirScoringRuleData,
  targets: Readonly<Record<string, { label: string; type: string }>> = {},
): PirScoringRuleFormData => {
  const base: PirScoringRuleFormData = {
    ...emptyScoringRule(),
    id: data.id ?? uuid(),
    points: data.points,
    appliesTo: data.applies_to_type ?? null,
  };
  const { condition } = data;
  if (condition.kind === 'property') {
    const filters = typeof condition.filters === 'string' ? condition.filters : JSON.stringify(condition.filters ?? null);
    return { ...base, kind: 'property', filters: deserializeFilterGroupForFrontend(filters) };
  }
  const rel1 = condition.relationship_type ?? null;
  const both = condition.direction === 'either';
  return {
    ...base,
    kind: 'linked',
    hops: condition.kind === 'path' ? 'two' : 'direct',
    rel1,
    dir1: condition.direction === 'to' ? 'incoming' : 'outgoing',
    bi1: both && !isSymmetric(rel1),
    inter: condition.kind === 'path' ? condition.intermediate_type ?? null : null,
    rel2: condition.kind === 'path' ? condition.second_relationship_type ?? null : null,
    ends: (condition.target_ids ?? []).map((id) => ({ value: id, label: targets[id]?.label ?? id, type: targets[id]?.type ?? '' })),
  };
};

const startsWithVowel = (text: string) => /^[aeiou]/i.test(text);

/**
 * The entity a scoring rule is about and the condition it must meet: "intrusion set" and "that targets Financial
 * services".
 *
 * @param rule The rule.
 * @param t Translates the words.
 * @param typeLabel The label of an entity type.
 * @param describeFilters Sums up the filters of a property, "these properties" when not given.
 * @returns The subject and the condition.
 */
const scoringRuleParts = (
  rule: PirScoringRuleFormData,
  t: Translate,
  typeLabel: (type: string) => string,
  describeFilters?: (filters: FilterGroup | null) => string,
): { subject: string; condition: string } => {
  const lower = (type: string) => typeLabel(type).toLowerCase();
  const subject = rule.appliesTo ? lower(rule.appliesTo) : t('flagged entity');
  const names = rule.ends.map(({ label }) => label);
  const targets = names.length <= 1
    ? (names[0] ?? '')
    : `${names.slice(0, -1).join(', ')} ${t('or')} ${names[names.length - 1]}`;
  const first = rule.rel1 && rule.dir1 ? t(verbKey(rule.rel1, rule.dir1)) : '';
  const firstText = rule.rel1 && rule.dir1 && firstHopBothWays(rule) && !isSymmetric(rule.rel1)
    ? t('{relationship} or {inverse}', { values: { relationship: first, inverse: t(inverseKey(rule.rel1, rule.dir1)) } })
    : first;
  let condition = '';
  if (rule.kind === 'property') {
    const properties = describeFilters ? describeFilters(rule.filters) : '';
    condition = properties
      ? t('that has {properties}', { values: { properties } })
      : t('that has these properties');
  } else if (rule.hops === 'direct') {
    condition = t('that {relationship} {targets}', { values: { relationship: firstText, targets } });
  } else if (rule.hops === 'two' && rule.inter && rule.rel2) {
    const inter = lower(rule.inter);
    const type = startsWithVowel(inter)
      ? t('an {type}', { values: { type: inter } })
      : t('a {type}', { values: { type: inter } });
    condition = t('that {relationship} {type} that {relationship2} {targets}', {
      values: { relationship: firstText, type, relationship2: t(verbKey(rule.rel2, 'outgoing')), targets },
    });
  }
  return { subject, condition };
};

/**
 * The sentence a scoring rule reads as: "Adjusts the weighting by 10 for each intrusion set that targets Financial
 * services".
 *
 * @param rule The rule.
 * @param t Translates the words.
 * @param typeLabel The label of an entity type.
 * @param describeFilters Sums up the filters of a property, "these properties" when not given.
 * @returns The sentence.
 */
export const scoringRuleSentence = (
  rule: PirScoringRuleFormData,
  t: Translate,
  typeLabel: (type: string) => string,
  describeFilters?: (filters: FilterGroup | null) => string,
): string => {
  const { subject, condition } = scoringRuleParts(rule, t, typeLabel, describeFilters);
  return t('Adjusts the weighting by {points} for each {subject} {condition}', { values: { points: rule.points, subject, condition } });
};

/**
 * What a scoring rule matches, without its points, for the explanation of a match: "Intrusion set that targets
 * Financial services".
 *
 * @param rule The rule.
 * @param t Translates the words.
 * @param typeLabel The label of an entity type.
 * @param describeFilters Sums up the filters of a property, "these properties" when not given.
 * @returns The phrase, starting with a capital letter.
 */
export const scoringRulePhrase = (
  rule: PirScoringRuleFormData,
  t: Translate,
  typeLabel: (type: string) => string,
  describeFilters?: (filters: FilterGroup | null) => string,
): string => {
  const { subject, condition } = scoringRuleParts(rule, t, typeLabel, describeFilters);
  const phrase = `${subject} ${condition}`.trim();
  return phrase.charAt(0).toUpperCase() + phrase.slice(1);
};

/**
 * Tells if a scoring rule still applies to the flagged types: the type it applies to is still flagged, and its
 * relationships are still offered for the types it applies to.
 */
const isScoringRuleStale = (
  rule: PirScoringRuleFormData,
  subjectTypes: string[],
  allTypes: string[],
  mapping: PirRelationMapping,
): boolean => {
  if (rule.appliesTo && !subjectTypes.includes(rule.appliesTo)) return true;
  if (rule.kind !== 'linked' || !rule.rel1 || !rule.dir1) return false;
  const sources = rule.appliesTo ? [rule.appliesTo] : subjectTypes;
  const options = hopOptions(sources, allTypes, mapping);
  // A symmetric relationship is offered once, whatever the direction it was read with.
  const first = options.find((option) => option.value === hopValue(rule.rel1 as string, rule.dir1 as PirHopDirection))
    ?? (isSymmetric(rule.rel1) ? options.find((option) => option.rel === rule.rel1) : undefined);
  if (!first) return true;
  if (rule.hops !== 'two') return false;
  return !rule.inter
    || !first.endTypes.includes(rule.inter)
    || !secondHopOptions(rule.inter, allTypes, mapping).some((option) => option.rel === rule.rel2);
};

/**
 * Finds the saved scoring rules that no longer apply to the flagged types (the user changed them after saving the
 * rules): the backend refuses them, so they must be edited or removed first.
 *
 * @param criteria The criteria, each with an id and its scoring rules.
 * @param subjectTypes The flagged types.
 * @param allTypes The entity types of the platform.
 * @param mapping The relationships the platform allows between two types.
 * @returns The ids of the stale rules by criterion id, only for the criteria having some.
 */
export const staleScoringRules = (
  criteria: ReadonlyArray<{ id: string; scoring_rules: readonly PirScoringRuleFormData[] }>,
  subjectTypes: string[],
  allTypes: string[],
  mapping: PirRelationMapping,
): Record<string, string[]> => Object.fromEntries(criteria
  .map(({ id, scoring_rules }) => [id, scoring_rules.filter((rule) => isScoringRuleStale(rule, subjectTypes, allTypes, mapping)).map((rule) => rule.id)] as const)
  .filter(([, ruleIds]) => ruleIds.length > 0));

/**
 * Tells if the condition of a rule is complete, whatever its points.
 *
 * @param rule The rule.
 * @returns True when complete.
 */
export const isScoringConditionComplete = (rule: PirScoringRuleFormData): boolean => isScoringRuleComplete({ ...rule, points: 1 });

/**
 * Reads the points the user typed: a whole number other than 0, null otherwise.
 *
 * @param text The text of the points field.
 * @returns The points, or null.
 */
export const parseScoringPoints = (text: string): number | null => {
  const points = Number(text.trim());
  return text.trim() !== '' && Number.isInteger(points) && points !== 0 ? points : null;
};
