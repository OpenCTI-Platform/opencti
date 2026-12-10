import { NO_AUTHOR_ID, NO_MARKING_ID, type ObjectToParse } from '../../../../../components/graph/utils/useGraphParser';
import { isOutsideTimeRange } from '../../../../../components/graph/utils/graphTimeRange';
import type { GraphLink } from '../../../../../components/graph/graph.types';
import { defaultDate, getMainRepresentative } from '../../../../../utils/defaultRepresentatives';
import { jsDate } from '../../../../../utils/Time';
import type { ScoringLink } from './ttpAnalyser';
import type { TechniqueUsage } from './matrixTypes';

export type MatrixRelationshipType = 'uses' | 'indicates' | 'object';

export const MATRIX_RELATIONSHIP_TYPES: MatrixRelationshipType[] = ['uses', 'indicates', 'object'];

export interface InvestigationMatrixFilters {
  disabledEntityTypes: string[];
  disabledRelationshipTypes: MatrixRelationshipType[];
  disabledMarkings: string[];
  disabledCreators: string[];
  /** The linked entities that count; none = all of them. */
  linkedEntityIds: string[];
  /** ISO dates; undefined = the whole range. */
  timeRange?: [string, string];
  /** The fewest linked entities a technique needs to stay scored; undefined = no minimum. */
  minFrequency?: number;
}

export const DEFAULT_MATRIX_FILTERS: InvestigationMatrixFilters = {
  disabledEntityTypes: [],
  disabledRelationshipTypes: [],
  disabledMarkings: [],
  disabledCreators: [],
  linkedEntityIds: [],
};

export const hasActiveMatrixFilters = (filters: InvestigationMatrixFilters): boolean => {
  return filters.disabledEntityTypes.length > 0
    || filters.disabledRelationshipTypes.length > 0
    || filters.disabledMarkings.length > 0
    || filters.disabledCreators.length > 0
    || filters.linkedEntityIds.length > 0
    || !!filters.timeRange
    || filters.minFrequency !== undefined;
};

export interface MatrixLinkedEntity { id: string; name: string; entity_type: string }

export interface MatrixFilterOptions {
  entityTypes: string[];
  relationshipTypes: MatrixRelationshipType[];
  markings: { id: string; definition: string }[];
  authors: { id: string; name: string }[];
  linkedEntities: MatrixLinkedEntity[];
  /** Scoring links as the time range scale reads them. */
  datedLinks: Pick<GraphLink, 'parent_types' | 'defaultDate'>[];
}

// What the marking and author filters read: the link and its linked entity, never the attack pattern.
// A contains link carries no marking and no author of its own: it holds those of its container,
// which is its linked entity.
const linkElements = ({ relationship, entity }: ScoringLink) => {
  return relationship.relationship_type === 'object' ? [entity] : [relationship, entity];
};

// As in the graph, an element without marking or author stands under "None".
const markingsOf = (object: ObjectToParse, noneLabel: string) => {
  const markings = object.objectMarking ?? [];
  if (markings.length === 0) return [{ id: NO_MARKING_ID, definition: noneLabel }];
  return markings.map(({ id, definition }) => ({ id, definition }));
};

const authorOf = (object: ObjectToParse, noneLabel: string) => {
  return object.createdBy?.id ? { id: object.createdBy.id, name: object.createdBy.name } : { id: NO_AUTHOR_ID, name: noneLabel };
};

const linkMarkings = (link: ScoringLink, noneLabel = '') => linkElements(link).flatMap((object) => markingsOf(object, noneLabel));

const linkAuthors = (link: ScoringLink, noneLabel = '') => linkElements(link).map((object) => authorOf(object, noneLabel));

const relationshipDate = (relationship: ObjectToParse) => jsDate(defaultDate(relationship));

// An attack pattern is a linked entity only through a "uses" between two of them. Picked, it would drop that relationship
// and keep nothing else: it is not offered, and a stored id of one picks nothing.
const isLinkedEntityOption = (entity: ObjectToParse) => entity.entity_type !== 'Attack-Pattern';

// One pass, first occurrence kept: an investigation can hold thousands of scoring links.
const uniqueById = <T extends { id: string }>(items: T[]) => {
  const seen = new Set<string>();
  return items.filter(({ id }) => {
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
};

/**
 * What the filter lists offer: only what the scoring links of the investigation hold.
 * The linked entities are sorted as their list groups them: by the translated label of their type, then by name.
 */
export const getMatrixFilterOptions = (
  links: ScoringLink[],
  noneLabel: string,
  typeLabel: (entityType: string) => string = (entityType) => entityType,
): MatrixFilterOptions => {
  const relationshipTypes = new Set(links.map(({ relationship }) => relationship.relationship_type));
  return {
    entityTypes: [...new Set(links.map(({ entity }) => entity.entity_type))].sort(),
    relationshipTypes: MATRIX_RELATIONSHIP_TYPES.filter((type) => relationshipTypes.has(type)),
    markings: uniqueById(links.flatMap((link) => linkMarkings(link, noneLabel)))
      .sort((a, b) => a.definition.localeCompare(b.definition)),
    authors: uniqueById(links.flatMap((link) => linkAuthors(link, noneLabel)))
      .sort((a, b) => a.name.localeCompare(b.name)),
    linkedEntities: uniqueById(links.map(({ entity }) => entity).filter(isLinkedEntityOption))
      .map((entity) => ({ id: entity.id, name: getMainRepresentative(entity), entity_type: entity.entity_type }))
      .sort((a, b) => typeLabel(a.entity_type).localeCompare(typeLabel(b.entity_type)) || a.name.localeCompare(b.name)),
    // One entry per relationship, even when it scores both of its ends.
    datedLinks: uniqueById(links.map(({ relationship }) => relationship))
      .map((relationship) => ({ parent_types: relationship.parent_types, defaultDate: relationshipDate(relationship) })),
  };
};

/**
 * The label of each linked entity, by id: its name, with its type when another linked entity bears the same name,
 * and a number when the type is the same too. No two labels are the same.
 * FDS-WORKAROUND #72: the library keys the chips of a pick by label (fds-migration/LIBRARY-FEEDBACK.md).
 */
export const linkedEntityLabels = (entities: MatrixLinkedEntity[], typeLabel: (entityType: string) => string): Map<string, string> => {
  const nameCount = new Map<string, number>();
  entities.forEach(({ name }) => nameCount.set(name, (nameCount.get(name) ?? 0) + 1));
  const used = new Set<string>();
  return new Map(entities.map(({ id, name, entity_type }) => {
    const base = (nameCount.get(name) ?? 0) > 1 ? `${name} (${typeLabel(entity_type)})` : name;
    let label = base;
    for (let count = 2; used.has(label); count += 1) label = `${base} (${count})`;
    used.add(label);
    return [id, label];
  }));
};

const isLinkKept = (link: ScoringLink, filters: InvestigationMatrixFilters, interval?: [Date, Date], pickedIds?: Set<string>) => {
  return !(pickedIds && !pickedIds.has(link.entity.id))
    && !filters.disabledRelationshipTypes.includes(link.relationship.relationship_type as MatrixRelationshipType)
    && !filters.disabledEntityTypes.includes(link.entity.entity_type)
    && !linkMarkings(link).some(({ id }) => filters.disabledMarkings.includes(id))
    && !linkAuthors(link).some(({ id }) => filters.disabledCreators.includes(id))
    && !(interval && isOutsideTimeRange(relationshipDate(link.relationship), interval));
};

/** The stored time range as dates; undefined for the whole range. */
export const matrixFiltersInterval = (filters: InvestigationMatrixFilters): [Date, Date] | undefined => {
  return filters.timeRange ? [jsDate(filters.timeRange[0]), jsDate(filters.timeRange[1])] : undefined;
};

// The picked linked entities still offered: a stale id picks nothing. None left = every entity counts.
const pickedEntityIds = (links: ScoringLink[], filters: InvestigationMatrixFilters): Set<string> | undefined => {
  if (filters.linkedEntityIds.length === 0) return undefined;
  const linked = new Set(links.filter(({ entity }) => isLinkedEntityOption(entity)).map(({ entity }) => entity.id));
  const picked = new Set(filters.linkedEntityIds.filter((id) => linked.has(id)));
  return picked.size > 0 ? picked : undefined;
};

/** The scoring links the filters keep. */
export const filterScoringLinks = (links: ScoringLink[], filters: InvestigationMatrixFilters): ScoringLink[] => {
  if (!hasActiveMatrixFilters(filters)) return links;
  const interval = matrixFiltersInterval(filters);
  const pickedIds = pickedEntityIds(links, filters);
  // A "uses" between two attack patterns scores both ends: the relationship goes as soon as one of
  // its links is dropped, so a filtered-out entity never shows in a hover list.
  const dropped = new Set(
    links
      .filter((link) => !isLinkKept(link, filters, interval, pickedIds))
      .map(({ relationship }) => relationship.id),
  );
  if (dropped.size === 0) return links;
  return links.filter(({ relationship }) => !dropped.has(relationship.id));
};

/** Clamps a typed or stored value into [1, max]; undefined for an empty or non-numeric value. Decimals round to nearest. */
export const clampFrequency = (value: number | string | undefined, max: number): number | undefined => {
  if (value === undefined || String(value).trim() === '') return undefined;
  const number = Number(value);
  if (!Number.isFinite(number)) return undefined;
  return Math.max(1, Math.min(max, Math.round(number)));
};

/** Usage without the techniques linked to fewer than `min` entities; unchanged when `min` is undefined. */
export const applyFrequencyFilter = (usage: Map<string, TechniqueUsage>, min: number | undefined): Map<string, TechniqueUsage> => {
  // Every scored technique is linked to one entity at least.
  if (min === undefined || min <= 1) return usage;
  return new Map([...usage].filter(([, { score }]) => score >= min));
};
