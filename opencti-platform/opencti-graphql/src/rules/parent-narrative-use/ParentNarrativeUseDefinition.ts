import { RELATION_SUBNARRATIVE_OF, RELATION_USES } from '../../schema/stixCoreRelationship';
import type { RuleDefinition } from '../../types/rules';
import { ENTITY_TYPE_NARRATIVE } from '../../modules/narrative/narrative-types';

const id = 'parent_narrative_use';
const name = 'Usage propagation of parent narratives';
const description = 'Propagate a usage from a sub-narrative to its parent.';
const category = 'Parent-child propagation';
const display = {
  if: [
    {
      source: 'Entity A',
      source_color: '#ff9800',
      relation: 'relationship_uses',
      target: 'Narrative B',
      target_color: '#4caf50',
    },
    {
      source: 'Narrative B',
      source_color: '#4caf50',
      relation: 'relationship_subnarrative-of',
      target: 'Narrative C',
      target_color: '#00bcd4',
    },
  ],
  then: [
    {
      action: 'CREATE',
      relation: 'relationship_uses',
      source: 'Entity A',
      source_color: '#ff9800',
      target: 'Narrative C',
      target_color: '#00bcd4',
    },
  ],
};

// For rescan
const scan = {
  types: [RELATION_USES],
  toTypes: [ENTITY_TYPE_NARRATIVE],
};

// For live
const filterUses = {
  types: [RELATION_USES],
  toTypes: [ENTITY_TYPE_NARRATIVE],
};
const filterSubNarrativeOf = {
  types: [RELATION_SUBNARRATIVE_OF],
  fromTypes: [ENTITY_TYPE_NARRATIVE],
  toTypes: [ENTITY_TYPE_NARRATIVE],
};
const scopes = [
  { filters: filterUses, attributes: [] },
  { filters: filterSubNarrativeOf, attributes: [] },
];

const definition: RuleDefinition = { id, name, description, scan, scopes, category, display };
export default definition;
