import { EXPANSION_MAX_ELEMENTS, fetchRelationshipPages } from '../../../components/graph/utils/graphExpansion';

type EntityRefs = ReadonlyArray<{ id: string }> | null | undefined;

interface HuntForInvestigation {
  // The hunt, null when the user cannot see it anymore.
  hunt: {
    id: string;
    huntStartsFrom?: EntityRefs;
    huntLooksFor?: EntityRefs;
    huntScope?: EntityRefs;
  } | null | undefined;
  items: ReadonlyArray<{ outcome: string; sources: ReadonlyArray<{ entity_id: string }> }>;
}

const entityIdsOf = (items: HuntForInvestigation['items']) => new Set(items.flatMap(({ sources }) => sources.map(({ entity_id }) => entity_id)));

export const seenEntityIds = ({ items }: Pick<HuntForInvestigation, 'items'>) => [...entityIdsOf(items.filter(({ outcome }) => outcome === 'seen'))];

// What was searched and not seen stays out, even when the hunt starts from it: the graph remains readable.
export const investigatedEntityIds = ({ hunt, items }: HuntForInvestigation) => {
  const seen = seenEntityIds({ items });
  if (!hunt) return seen;
  const searched = entityIdsOf(items);
  const startsFrom = (hunt.huntStartsFrom ?? []).filter(({ id }) => !searched.has(id));
  return [...new Set([hunt.id, ...[...startsFrom, ...(hunt.huntLooksFor ?? []), ...(hunt.huntScope ?? [])].map(({ id }) => id), ...seen])];
};

// An investigation only draws the links it contains: the entities alone would be left unconnected.
export const withLinksBetween = async (entityIds: string[]) => {
  const linkIds = new Set<string>();
  await fetchRelationshipPages(
    {
      mode: 'and',
      filterGroups: [],
      filters: [{ key: ['fromId'], values: entityIds }, { key: ['toId'], values: entityIds }],
    },
    (relationships) => {
      relationships.forEach(({ id }) => linkIds.add(id));
      return entityIds.length + linkIds.size < EXPANSION_MAX_ELEMENTS;
    },
  );
  return [...entityIds, ...linkIds].slice(0, Math.max(entityIds.length, EXPANSION_MAX_ELEMENTS));
};
