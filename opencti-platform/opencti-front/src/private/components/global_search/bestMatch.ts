import type { SearchNode } from './globalSearchKit';

const EXACT = 3;
const STARTS_NAME = 2;
const STARTS_ALIAS = 1;

const rankOf = (node: SearchNode, query: string) => {
  const name = node.representative.main.toLowerCase();
  const aliases = (node.aliases ?? []).map((alias) => (alias ?? '').toLowerCase());
  if (name === query || aliases.includes(query)) return EXACT;
  // An indicator starting with the text is rarely what was meant.
  if (node.entity_type === 'Indicator') return 0;
  if (name.startsWith(query)) return STARTS_NAME;
  return aliases.some((alias) => alias.startsWith(query)) ? STARTS_ALIAS : 0;
};

/**
 * The entity the text most likely names: exact name or alias, then a name, then an alias, starting with it.
 * The shortest name wins between equals ("ama" is Amadey before "Amadey loader sighting"), then the order received.
 */
export const bestMatch = (nodes: SearchNode[], text: string): SearchNode | undefined => {
  const query = text.trim().toLowerCase();
  if (!query) return undefined;
  return nodes
    .map((node) => ({ node, rank: rankOf(node, query) }))
    .filter(({ rank }) => rank > 0)
    .sort((a, b) => b.rank - a.rank || a.node.representative.main.length - b.node.representative.main.length)[0]?.node;
};
