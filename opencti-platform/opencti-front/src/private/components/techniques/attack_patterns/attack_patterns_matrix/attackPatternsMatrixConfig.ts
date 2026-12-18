export type MatrixVariant = 'default' | 'investigation';

export interface MatrixTechniqueLike {
  name: string;
  x_mitre_id?: string | null;
}

export interface MatrixConfig {
  formatLabel: (ap: MatrixTechniqueLike) => string;
  compareTechniques: (a: MatrixTechniqueLike, b: MatrixTechniqueLike) => number;
  badgeColors?: { color: string; textColor: string };
  canAdd: boolean;
  keyboardCells: boolean;
  // When false, sub-techniques keep the order the API returns.
  sortSubTechniques: boolean;
  // When true, the matrix fills its parent instead of sizing itself from the viewport and the page margins.
  fillParent: boolean;
}

const MITRE_ID_REGEX = /^T(\d+(?:\.\d+)*)$/i;

// Returns the numeric segments of a technique ID such as T1074, T1074.001 or T1548.002.001,
// or null when not a T-ID. A shorter ID sorts before its descendants (see compareByMitreId).
const parseMitreId = (id?: string | null): number[] | null => {
  const match = id ? MITRE_ID_REGEX.exec(id) : null;
  if (!match) return null;
  return match[1].split('.').map(Number);
};

export const compareByMitreId = (a: MatrixTechniqueLike, b: MatrixTechniqueLike): number => {
  const idA = parseMitreId(a.x_mitre_id);
  const idB = parseMitreId(b.x_mitre_id);
  if (idA && !idB) return -1;
  if (!idA && idB) return 1;
  if (idA && idB) {
    const length = Math.min(idA.length, idB.length);
    for (let i = 0; i < length; i += 1) {
      if (idA[i] !== idB[i]) return idA[i] - idB[i];
    }
    if (idA.length !== idB.length) return idA.length - idB.length;
  }
  return a.name.localeCompare(b.name);
};

// Sorts a depth-first flat list (depth 1 = child, 2 = grandchild...) among siblings only,
// so every sub-technique stays right under its own parent.
export const sortSubTechniquesBySiblings = <T extends MatrixTechniqueLike & { depth: number }>(
  subs: ReadonlyArray<T>,
  compare: (a: MatrixTechniqueLike, b: MatrixTechniqueLike) => number,
): T[] => {
  type TreeNode = { item: T; children: TreeNode[] };
  const roots: TreeNode[] = [];
  const stack: TreeNode[] = [];
  for (const item of subs) {
    const node: TreeNode = { item, children: [] };
    while (stack.length >= item.depth) stack.pop();
    (stack.length > 0 ? stack[stack.length - 1].children : roots).push(node);
    stack.push(node);
  }
  const flatten = (nodes: TreeNode[]): T[] => [...nodes]
    .sort((a, b) => compare(a.item, b.item))
    .flatMap((n) => [n.item, ...flatten(n.children)]);
  return flatten(roots);
};

const defaultConfig = (isCoverage: boolean): MatrixConfig => ({
  formatLabel: (ap) => ap.name,
  compareTechniques: (a, b) => a.name.localeCompare(b.name),
  badgeColors: undefined,
  canAdd: !isCoverage,
  keyboardCells: false,
  sortSubTechniques: false,
  fillParent: false,
});

const investigationConfig: MatrixConfig = {
  formatLabel: (ap) => (ap.x_mitre_id ? `${ap.x_mitre_id} - ${ap.name}` : ap.name),
  compareTechniques: compareByMitreId,
  // FDS-WORKAROUND #82: --black-800 is not compiled into dist/index.css — see fds-migration/LIBRARY-FEEDBACK.md #82
  badgeColors: { color: 'var(--gray-800)', textColor: 'var(--gray-100)' },
  canAdd: false,
  keyboardCells: true,
  sortSubTechniques: true,
  fillParent: true,
};

export const getMatrixConfig = (variant: MatrixVariant | undefined, isCoverage: boolean): MatrixConfig => {
  return variant === 'investigation' ? investigationConfig : defaultConfig(isCoverage);
};
