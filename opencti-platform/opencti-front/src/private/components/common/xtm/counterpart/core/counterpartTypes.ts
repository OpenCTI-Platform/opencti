// The object types the products answer, as sent: OpenAEV LocalObjectService (asset, attack_pattern,
// vulnerability, scenario, inject), OpenCRQ xtm.lookup (asset, vulnerability, or a threat's STIX type)
// and XTM One's inventory (asset). A type OpenCTI knows too keeps OpenCTI's own name for it. The i18n
// scanners read only .jsx/.tsx files, so these keys are kept in the catalogs by hand.
const COUNTERPART_TYPE_LABELS: ReadonlyMap<string, string> = new Map([
  ['asset', 'Asset'],
  ['attack_pattern', 'entity_Attack-Pattern'],
  ['vulnerability', 'entity_Vulnerability'],
  ['scenario', 'Scenario'],
  ['inject', 'Inject'],
  ['intrusion-set', 'entity_Intrusion-Set'],
  ['threat-actor', 'entity_Threat-Actor'],
  ['campaign', 'entity_Campaign'],
]);

/** The translated label of a counterpart's type; undefined (no chip) for a type OpenCTI does not know. */
export const counterpartTypeLabelOf = (objectType: string | null | undefined, t_i18n: (message: string) => string): string | undefined => {
  const label = objectType ? COUNTERPART_TYPE_LABELS.get(objectType) : undefined;
  return label ? t_i18n(label) : undefined;
};
