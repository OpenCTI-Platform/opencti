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

export interface InvestigationSelectionElement {
  id: string;
  from?: { id?: string } | null;
  to?: { id?: string } | null;
}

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

export const isInvestigableSelection = (selectedTypes: string[], investigableTypes: string[]): boolean => {
  return selectedTypes.every((type) => INVESTIGABLE_ABSTRACT_TYPES.includes(type) || investigableTypes.includes(type));
};

// "APT28 +299 (12/14/2026 11:32 AM)": the first element and how many others were selected.
export const investigationDefaultName = (firstName: string, numberOfElements: number, date: string): string => {
  const others = numberOfElements > 1 ? ` +${numberOfElements - 1}` : '';
  return `${firstName}${others} (${date})`;
};
