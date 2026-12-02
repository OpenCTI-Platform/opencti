// PoC opencti#3571 (cross-type merge). Throwaway code: no imports from middleware to avoid cycles.
const GROUPS: string[][] = [
  ['Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual'],
  ['Malware', 'Tool'],
];

export const pocRedirect = { enabled: false, hits: 0, relationAdaptations: 0 };

// Types a lookup must cover so that an entity whose type changed is still found.
export const pocLookupTypes = (type: string): string | string[] => {
  if (!pocRedirect.enabled) return type;
  const group = GROUPS.find((g) => g.includes(type));
  return group ?? type;
};

export const pocIsGroupedType = (type: string) => GROUPS.some((g) => g.includes(type));
