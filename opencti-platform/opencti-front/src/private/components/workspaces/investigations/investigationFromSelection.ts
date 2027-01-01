import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { KnownLink } from './InvestigationExpandDialogContent';

// Abstract types lists filter on: the schema gives only the concrete ones
const INVESTIGABLE_ABSTRACT_TYPES = [
  'Stix-Core-Object',
  'Stix-Domain-Object',
  'Stix-Cyber-Observable',
  'Container',
  'Case',
  'Identity',
  'Location',
  'Threat-Actor',
  'Hashed-Observable',
  'stix-core-relationship',
  'stix-sighting-relationship',
];

// Checked by the platform after the search, which drops the entities whose relationship the user cannot see
const POST_FILTERED_KEYS = ['regardingOf', 'dynamicRegardingOf'];

// These filters exist on entity lists only, whose query fetches more pages to make up for the dropped entities
export const hasPostFilteredKey = (filters?: FilterGroup | null): boolean => {
  if (!filters) {
    return false;
  }
  return filters.filters.some(({ key }) => POST_FILTERED_KEYS.includes(key))
    || filters.filterGroups.some((group) => hasPostFilteredKey(group));
};

// The relationship types a Knowledge tab Entities view lists, from its "regardingOf" filter on the tab's entity
export const knowledgeRelationshipTypes = (filters: FilterGroup | null | undefined, knowledgeEntityId?: string): string[] | null => {
  if (!filters || !knowledgeEntityId) {
    return null;
  }
  for (const filter of filters.filters) {
    if (filter.key === 'regardingOf') {
      const subFilters = filter.values as unknown as { key: string; values?: string[] }[];
      const ids = subFilters.find(({ key }) => key === 'id')?.values ?? [];
      if (ids.includes(knowledgeEntityId)) {
        return subFilters.find(({ key }) => key === 'relationship_type')?.values ?? [];
      }
    }
  }
  for (const group of filters.filterGroups) {
    const types = knowledgeRelationshipTypes(group, knowledgeEntityId);
    if (types) {
      return types;
    }
  }
  return null;
};

export interface InvestigationSelectionElement {
  id: string;
  entity_type?: string | null;
  from?: { id?: string; entity_type?: string | null } | null;
  to?: { id?: string; entity_type?: string | null } | null;
}

// A Shift selection keeps the rows without the fields of their columns: the ends of a relationship, the type of a sighting.
export const hasUnknownEnds = ({ entity_type, from, to }: InvestigationSelectionElement, relationshipTypes: string[]): boolean => {
  return from === undefined && to === undefined
    && (!entity_type || entity_type === 'stix-sighting-relationship' || relationshipTypes.includes(entity_type));
};

/**
 * Ids to investigate: each selected element, the source and target of selected relationships and sightings
 * (the graph draws no link without its ends), and the entity whose Knowledge tab the selection comes from.
 */
export const investigationEntityIds = (
  elements: InvestigationSelectionElement[],
  knowledgeEntityId?: string,
): string[] => {
  const ids = elements.flatMap(({ id, from, to }) => [id, from?.id, to?.id]);
  return Array.from(new Set([...ids, knowledgeEntityId].filter((id): id is string => !!id)));
};

// The relationships and sightings among these elements, each once: the investigation starts with them.
export const investigationLinks = (elements: InvestigationSelectionElement[]): KnownLink[] => {
  const links = new Map<string, KnownLink>();
  elements.forEach(({ id, entity_type, from, to }) => {
    if (entity_type && from?.id && from.entity_type && to?.id && to.entity_type) {
      links.set(id, {
        id,
        entity_type,
        source: { id: from.id, entity_type: from.entity_type },
        target: { id: to.id, entity_type: to.entity_type },
      });
    }
  });
  return [...links.values()];
};

export const isInvestigableSelection = (selectedTypes: string[], investigableTypes: string[]): boolean => {
  return selectedTypes.every((type) => INVESTIGABLE_ABSTRACT_TYPES.includes(type) || investigableTypes.includes(type));
};

// Counted as the platform validates it: an emoji, or a character and its variation selector, is one character
export const investigationNameLength = (name: string): number => {
  const surrogatePairs = name.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g) ?? [];
  const presentationSequences = name.match(/[^\uFE0F\uFE0E][\uFE0F\uFE0E]/g) ?? [];
  return name.length - surrogatePairs.length - presentationSequences.length;
};

// "APT28 +299 (12/14/2026 11:32 AM)": the first element and how many others were selected.
export const investigationDefaultName = (firstName: string, numberOfElements: number, date: string): string => {
  const others = numberOfElements > 1 ? ` +${numberOfElements - 1}` : '';
  return `${firstName}${others} (${date})`;
};
