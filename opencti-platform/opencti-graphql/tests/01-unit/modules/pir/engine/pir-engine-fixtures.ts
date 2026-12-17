import * as jsonpatch from 'fast-json-patch';
import { FilterMode, FilterOperator, type FilterGroup, PirType } from '../../../../../src/generated/graphql';
import type { DataEvent, SseEvent, StreamDataEventType } from '../../../../../src/types/event';
import type { StixObject } from '../../../../../src/types/stix-2-1-common';
import { STIX_EXT_OCTI } from '../../../../../src/types/stix-2-1-extensions';
import type { ParsedPir, ParsedPirCriterion, ParsedPirRule, PirRuleKind, PirRelationshipSide } from '../../../../../src/modules/pir/pir-types';

// An element of a fixture event: its internal id, its OpenCTI type and its STIX standard id.
export interface FixtureElement {
  id: string;
  type: string;
  standardId: string;
}

export const INTRUSION_SET: FixtureElement = {
  id: 'intrusion-set-internal-id',
  type: 'Intrusion-Set',
  standardId: 'intrusion-set--0b4cd2f6-1d77-4b65-a9e6-3e0a7a9c1a01',
};
export const MALWARE: FixtureElement = {
  id: 'malware-internal-id',
  type: 'Malware',
  standardId: 'malware--1c5de307-2e88-4c76-b0f7-4f1b8b0d2b02',
};
export const SECTOR: FixtureElement = {
  id: 'sector-internal-id',
  type: 'Sector',
  standardId: 'identity--2d6ef418-3f99-4d87-81a8-5a2c9c1e3c03',
};
export const ATTACK_PATTERN: FixtureElement = {
  id: 'attack-pattern-internal-id',
  type: 'Attack-Pattern',
  standardId: 'attack-pattern--3e7f0529-4a0a-4e98-92b9-6b3d0d2f4d04',
};
export const REPORT: FixtureElement = {
  id: 'report-internal-id',
  type: 'Report',
  standardId: 'report--4f80163a-5b1b-4fa9-a3ca-7c4e1e305e05',
};

/**
 * Build a filter group made of one filter.
 *
 * @param key The filter key.
 * @param values The filter values, strings or nested filter values.
 * @param operator The filter operator.
 * @returns A filter group.
 */
export const buildFilterGroup = (
  key: string,
  values: unknown[],
  operator: FilterOperator = FilterOperator.Eq,
): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: [{
    key: [key],
    values: values as string[],
    operator,
    mode: FilterMode.Or,
  }],
});

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @returns A filter group.
 */
export const buildAndFilterGroup = (filters: [string, unknown[], FilterOperator?][]): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: filters.map(([key, values, operator]) => ({
    key: [key],
    values: values as string[],
    operator: operator ?? FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

/**
 * Build a parsed rule.
 *
 * @param kind The kind of the rule.
 * @param filters The filters of the rule.
 * @param relationshipSide The relationship side, for a relationship rule.
 * @returns A parsed rule.
 */
export const buildRule = (
  kind: PirRuleKind,
  filters: FilterGroup,
  relationshipSide?: PirRelationshipSide,
): ParsedPirRule => ({
  kind,
  filters,
  ...(relationshipSide ? { relationship_side: relationshipSide } : {}),
});

/**
 * Build a parsed criterion.
 *
 * @param id The criterion id.
 * @param mode How the rules combine.
 * @param entityTypesToFlag The types the criterion can flag.
 * @param rules The rules of the criterion.
 * @returns A parsed criterion.
 */
export const buildCriterion = (
  id: string,
  mode: 'and' | 'or',
  entityTypesToFlag: string[],
  rules: ParsedPirRule[],
): ParsedPirCriterion => ({
  id,
  name: `Criterion ${id}`,
  weight: 1,
  entity_types_to_flag: entityTypesToFlag,
  mode,
  rules,
});

/**
 * Build a parsed PIR holding the given criteria and no global filter.
 *
 * @param criteria The criteria of the PIR.
 * @returns A parsed PIR.
 */
export const buildPir = (criteria: ParsedPirCriterion[]): ParsedPir => ({
  id: 'pir-id',
  name: 'Pir',
  pir_type: PirType.ThreatLandscape,
  description: '',
  pir_rescan_days: 0,
  pir_criteria: criteria,
  pir_filters: { mode: FilterMode.And, filters: [], filterGroups: [] },
});

/**
 * Wrap a STIX payload into a raw stream event.
 *
 * @param eventType The event type.
 * @param stix The payload of the event.
 * @param context The update context (patches), for an update event.
 * @returns A stream event.
 */
export const buildEvent = (
  eventType: StreamDataEventType,
  stix: StixObject,
  context?: { patch: jsonpatch.Operation[]; reverse_patch: jsonpatch.Operation[] },
): SseEvent<DataEvent> => ({
  id: `${Date.now()}-0`,
  event: eventType,
  data: {
    version: '4',
    scope: 'external',
    type: eventType,
    origin: {},
    message: 'fixture',
    data: stix,
    ...(context ? { context: { ...context, changes: [] } } : {}),
  } as unknown as DataEvent,
});

/**
 * Build the STIX payload of an entity, as the converter produces it.
 *
 * @param element The entity.
 * @param extra Additional STIX attributes.
 * @param extensionExtra Additional attributes of the OpenCTI extension.
 * @returns A STIX payload.
 */
export const buildEntityStix = (
  element: FixtureElement,
  extra: Record<string, unknown> = {},
  extensionExtra: Record<string, unknown> = {},
): StixObject => ({
  id: element.standardId,
  type: element.standardId.split('--')[0],
  spec_version: '2.1',
  ...extra,
  extensions: {
    [STIX_EXT_OCTI]: {
      extension_type: 'property-extension',
      id: element.id,
      type: element.type,
      ...extensionExtra,
    },
  },
} as unknown as StixObject);

/**
 * Build the STIX payload of a relationship between two elements, as the converter produces it.
 *
 * @param id The relationship internal id.
 * @param relationshipType The relationship type (OpenCTI type of the relationship).
 * @param from The source element.
 * @param to The target element.
 * @param extensionExtra Additional attributes of the OpenCTI extension.
 * @returns A STIX payload.
 */
export const buildRelationshipStix = (
  id: string,
  relationshipType: string,
  from: FixtureElement,
  to: FixtureElement,
  extensionExtra: Record<string, unknown> = {},
): StixObject => ({
  id: `relationship--${id}`,
  type: 'relationship',
  spec_version: '2.1',
  relationship_type: relationshipType,
  source_ref: from.standardId,
  target_ref: to.standardId,
  extensions: {
    [STIX_EXT_OCTI]: {
      extension_type: 'property-extension',
      id,
      type: relationshipType,
      source_ref: from.id,
      source_type: from.type,
      target_ref: to.id,
      target_type: to.type,
      is_inferred: false,
      ...extensionExtra,
    },
  },
} as unknown as StixObject);

/**
 * Build the STIX payload of a sighting, as the converter produces it.
 *
 * @param id The sighting internal id.
 * @param sightingOf What was sighted.
 * @param whereSighted Where it was sighted.
 * @param negative True for a false positive.
 * @returns A STIX payload.
 */
export const buildSightingStix = (
  id: string,
  sightingOf: FixtureElement,
  whereSighted: FixtureElement,
  negative: boolean,
): StixObject => ({
  id: `sighting--${id}`,
  type: 'sighting',
  spec_version: '2.1',
  sighting_of_ref: sightingOf.standardId,
  where_sighted_refs: [whereSighted.standardId],
  extensions: {
    [STIX_EXT_OCTI]: {
      extension_type: 'property-extension',
      id,
      type: 'stix-sighting-relationship',
      sighting_of_ref: sightingOf.id,
      sighting_of_type: sightingOf.type,
      where_sighted_refs: [whereSighted.id],
      where_sighted_types: [whereSighted.type],
      negative,
    },
  },
} as unknown as StixObject);

/**
 * Build the update event of an element from its previous and new payloads,
 * with the patches computed the way the stream does.
 *
 * @param previous The payload before the update.
 * @param current The payload after the update.
 * @returns An update stream event.
 */
export const buildUpdateEvent = (previous: StixObject, current: StixObject): SseEvent<DataEvent> => {
  return buildEvent(
    'update',
    current,
    {
      patch: jsonpatch.compare(previous, current),
      reverse_patch: jsonpatch.compare(current, previous),
    },
  );
};
