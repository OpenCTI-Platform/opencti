export interface VocabularyCategoryFields<Key extends string = string> {
  readonly key: Key;
  readonly entity_types: readonly string[];
  readonly fields: readonly { readonly key: string }[];
}

/**
 * The vocabulary category of an entity attribute, or undefined when the attribute is not a vocabulary.
 * The only category holding the attribute wins whatever its entity types: Threat-Actor-Individual uses attack_resource_level_ov
 * and attack_motivation_ov without being listed in their entity_types. The entity type decides when several categories
 * share the attribute (sophistication, severity, roles, threat_actor_types).
 */
export const findAttributeCategory = <Key extends string>(
  categories: readonly VocabularyCategoryFields<Key>[],
  entityType: string | null | undefined,
  attribute: string,
): Key | undefined => {
  const candidates = categories.filter(({ fields }) => fields.some(({ key }) => key === attribute));
  if (candidates.length === 1) return candidates[0].key;
  return candidates.find(({ entity_types }) => !!entityType && entity_types.includes(entityType))?.key;
};
