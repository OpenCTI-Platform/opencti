import { describe, expect, it } from 'vitest';
import { buildLocalMustFilter } from '../../../src/database/engine-query-builder';
import { PROJECTION_LOOKUP_BATCH_SIZE } from '../../../src/modules/workflow/domain/workflow-draft-projection';

// Half the 1024 floor of the search clause limit, leaving room for the rest of the search.
const MAX_LOOKUP_CLAUSES = 512;

interface QueryNode {
  bool?: Record<string, unknown>;
  [clause: string]: unknown;
}

const isQueryNode = (value: unknown): value is QueryNode => typeof value === 'object' && value !== null;

const countLeafClauses = (node: QueryNode): number => {
  if (!node.bool) return 1;
  return Object.values(node.bool)
    .flatMap((child) => (Array.isArray(child) ? child : [child]))
    .filter(isQueryNode)
    .reduce((total, child) => total + countLeafClauses(child), 0);
};

describe('draft workflow projection lookup clauses', () => {
  it('should keep the entity_id filter of one lookup batch under half the search clause limit', () => {
    const ids = Array.from({ length: PROJECTION_LOOKUP_BATCH_SIZE }, (_, i) => `draft-${i}`);
    const filter = buildLocalMustFilter({ key: ['entity_id'], values: ids });
    expect(countLeafClauses(filter)).toBeLessThanOrEqual(MAX_LOOKUP_CLAUSES);
  });
});
