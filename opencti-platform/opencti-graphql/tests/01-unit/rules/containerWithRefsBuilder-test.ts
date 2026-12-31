import { beforeEach, describe, expect, it, vi } from 'vitest';
import buildContainerRefsRule from '../../../src/rules/containerWithRefsBuilder';
import { fullRelationsList, internalFindByIds } from '../../../src/database/middleware-loader';
import { FilterMode, FilterOperator } from '../../../src/generated/graphql';
import { RULE_PREFIX } from '../../../src/schema/general';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import type { RuleDefinition } from '../../../src/types/rules';
import type { StixReport } from '../../../src/types/stix-2-1-sdo';
import type { UpdateEvent } from '../../../src/types/event';

vi.mock('../../../src/database/middleware', () => ({
  createInferredRelation: vi.fn(),
  deleteInferredRuleElement: vi.fn(),
  stixLoadById: vi.fn(),
}));

vi.mock('../../../src/database/middleware-loader', () => ({
  fullRelationsList: vi.fn(async () => undefined),
  internalFindByIds: vi.fn(async () => []),
  internalLoadById: vi.fn(),
}));

vi.mock('../../../src/database/stream/stream-handler', () => ({
  publishStixToStream: vi.fn(),
}));

vi.mock('../../../src/database/data-changes', () => ({
  buildChanges: vi.fn(),
}));

vi.mock('../../../src/database/stream/stream-utils', () => ({
  buildStixUpdateEvent: vi.fn(),
}));

vi.mock('../../../src/schema/schemaUtils', () => ({
  convertStixToInternalTypes: vi.fn((type: string) => (type === 'identity' ? ['Identity', 'Organization'] : [type])),
  generateInternalType: vi.fn(() => 'Report'),
}));

const ruleDef = {
  id: 'report_refs_identity_part_of',
  name: 'Identity propagation in reports',
  description: 'Propagate identity part-of in reports',
  scan: { types: ['Report'], scopes: [] },
  scopes: [],
} as unknown as RuleDefinition;

const buildReport = (objectRefs: string[]): StixReport => ({
  id: 'report--11111111-1111-4111-8111-111111111111',
  spec_version: '2.1',
  type: 'report',
  name: 'Test report',
  published: '2026-01-01T00:00:00.000Z',
  object_refs: objectRefs,
  extensions: {
    [STIX_EXT_OCTI]: {
      id: 'report-internal-id',
      type: 'Report',
      extension_type: 'property-extension',
    },
  },
}) as unknown as StixReport;

describe('containerWithRefsBuilder', () => {
  beforeEach(() => {
    vi.mocked(fullRelationsList).mockClear();
    vi.mocked(internalFindByIds).mockReset();
    vi.mocked(internalFindByIds).mockResolvedValue([]);
  });

  it('should skip fullRelationsList when removed refs can no longer be found', async () => {
    const rule = buildContainerRefsRule(ruleDef, 'Report', {
      leftType: 'Identity',
      rightType: 'Identity',
      creationType: 'part-of',
      isSource: true,
    });
    const removedRef = 'identity--22222222-2222-4222-8222-222222222222';
    const report = buildReport([]);
    const event = {
      context: {
        reverse_patch: [{ op: 'add', path: '/object_refs/0', value: removedRef }],
      },
    } as unknown as UpdateEvent;

    await rule.update?.(report, event);

    expect(internalFindByIds).toHaveBeenCalledWith(expect.anything(), expect.anything(), [removedRef]);
    expect(fullRelationsList).not.toHaveBeenCalled();
  });

  it('should query fullRelationsList with removedIds wildcard filter when removed refs still exist', async () => {
    vi.mocked(internalFindByIds).mockResolvedValueOnce([
      { internal_id: 'identity-internal-id', standard_id: 'identity--22222222-2222-4222-8222-222222222222' } as never,
    ]);
    const rule = buildContainerRefsRule(ruleDef, 'Report', {
      leftType: 'Identity',
      rightType: 'Identity',
      creationType: 'part-of',
      isSource: true,
    });
    const removedRef = 'identity--22222222-2222-4222-8222-222222222222';
    const report = buildReport([]);
    const event = {
      context: {
        reverse_patch: [{ op: 'add', path: '/object_refs/0', value: removedRef }],
      },
    } as unknown as UpdateEvent;

    await rule.update?.(report, event);

    expect(fullRelationsList).toHaveBeenCalledTimes(1);
    const args = vi.mocked(fullRelationsList).mock.calls[0][3] as {
      fromId: string;
      filters: { mode: FilterMode; filters: Array<{ key: string[]; values: string[]; operator: FilterOperator }> };
    };
    expect(args.fromId).toBe('report-internal-id');
    expect(args.filters.mode).toBe(FilterMode.And);
    expect(args.filters.filters).toEqual([
      { key: [`${RULE_PREFIX}*.dependencies`], values: ['identity-internal-id_ref'], operator: FilterOperator.Wildcard },
    ]);
  });

  it('should skip fullRelationsList when added refs can no longer be found', async () => {
    const rule = buildContainerRefsRule(ruleDef, 'Report', {
      leftType: 'Identity',
      rightType: 'Identity',
      creationType: 'part-of',
      isSource: true,
    });
    const addedRef = 'identity--33333333-3333-4333-8333-333333333333';
    const report = buildReport([addedRef]);
    const event = {
      context: {
        reverse_patch: [{ op: 'remove', path: '/object_refs/0' }],
      },
    } as unknown as UpdateEvent;

    await rule.update?.(report, event);

    expect(internalFindByIds).toHaveBeenCalledWith(expect.anything(), expect.anything(), [addedRef]);
    expect(fullRelationsList).not.toHaveBeenCalled();
  });
});
