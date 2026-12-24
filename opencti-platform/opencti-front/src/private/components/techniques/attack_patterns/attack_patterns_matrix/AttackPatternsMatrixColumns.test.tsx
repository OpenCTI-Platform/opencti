import React, { Suspense, useEffect, useMemo } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, within } from '@testing-library/react';
import { useQueryLoader } from 'react-relay';
import { MockPayloadGenerator } from 'relay-test-utils';
import { OperationDescriptor } from 'relay-runtime';
import testRender from '../../../../../utils/tests/test-render';
import useQueryLoading from '../../../../../utils/hooks/useQueryLoading';
import AttackPatternsMatrix, { attackPatternsMatrixQuery } from './AttackPatternsMatrix';
import AttackPatternsMatrixColumns from './AttackPatternsMatrixColumns';
import { getMatrixConfig, MatrixVariant } from './attackPatternsMatrixConfig';
import { AttackPatternsMatrixQuery } from './__generated__/AttackPatternsMatrixQuery.graphql';
import type { CellDecoration } from './attackPatternsMatrixCellDecoration';

vi.mock('../../../../../utils/hooks/useTopBanner', () => ({ default: () => ({ height: 0 }) }));
vi.mock('../../../../../utils/hooks/useQueryLoading', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../../utils/hooks/useQueryLoading')>();
  return { ...actual, default: vi.fn(actual.default) };
});

// Since jsdom 31, computed styles resolve var(), and an undefined token computes to transparent. Unit tests do not
// load the design system stylesheet, so the tokens these tests read are defined on the root, with their library values.
const DESIGN_TOKENS: Record<string, string> = {
  '--black-1000': '#000',
  '--gray-100': '#f2f2f3',
  '--gray-800': '#313235',
  '--orange-400': '#f2933a',
  '--red-400': '#f14337',
  '--yellow-300': '#f6ce6a',
};
beforeEach(() => {
  Object.entries(DESIGN_TOKENS).forEach(([name, value]) => document.documentElement.style.setProperty(name, value));
});

// The colour a CSS value computes to, with the tokens above.
const resolveColor = (value: string) => {
  const probe = document.createElement('div');
  probe.style.color = value;
  document.body.appendChild(probe);
  const { color } = getComputedStyle(probe);
  probe.remove();
  return color;
};

const ZETA_ID = 'attack-pattern--zeta';
const ALPHA_ID = 'attack-pattern--alpha';
const SUB_ID = 'attack-pattern--alpha-sub';

const technique = (id: string, name: string, x_mitre_id: string, subAttackPatterns: unknown[] = []) => ({
  attack_pattern_id: id,
  name,
  description: null,
  x_mitre_id,
  subAttackPatterns,
  subAttackPatternsSearchText: null,
  killChainPhasesIds: [],
});

const DEFAULT_SUBS = [{ attack_pattern_id: SUB_ID, name: 'Sub', x_mitre_id: 'T1548.001', depth: 1 }];
// API order deliberately differs from both MITRE ID order and name order.
const UNORDERED_SUBS = [
  { attack_pattern_id: 'attack-pattern--sub-004', name: 'Sub Z', x_mitre_id: 'T1548.004', depth: 1 },
  { attack_pattern_id: 'attack-pattern--sub-001', name: 'Sub A', x_mitre_id: 'T1548.001', depth: 1 },
];

const matrixResolver = (alphaSubs: unknown[] = DEFAULT_SUBS) => (operation: OperationDescriptor) => MockPayloadGenerator.generate(operation, {
  AttackPatternsMatrix: () => ({
    attackPatternsOfPhases: [{
      kill_chain_id: 'phase-execution',
      kill_chain_name: 'mitre-attack',
      phase_name: 'execution',
      x_opencti_order: 1,
      attackPatterns: [
        technique(ZETA_ID, 'Zeta', 'T1078'),
        technique(ALPHA_ID, 'Alpha', 'T1548', alphaSubs),
      ],
    }],
  }),
});
const resolveMatrix = matrixResolver();
// Depth-first flat list: Sub B (depth 1) holds Grand Y and Grand X (depth 2), then Sub A (depth 1).
const NESTED_SUBS = [
  { attack_pattern_id: 'attack-pattern--sub-b', name: 'Sub B', x_mitre_id: 'T1548.002', depth: 1 },
  { attack_pattern_id: 'attack-pattern--grand-y', name: 'Grand Y', x_mitre_id: 'T1548.002.002', depth: 2 },
  { attack_pattern_id: 'attack-pattern--grand-x', name: 'Grand X', x_mitre_id: 'T1548.002.001', depth: 2 },
  { attack_pattern_id: 'attack-pattern--sub-a', name: 'Sub A', x_mitre_id: 'T1548.001', depth: 1 },
];

const LABEL_PATTERN = /^(Alpha|Zeta|T1078 - Zeta|T1548 - Alpha)$/;
const labels = () => screen.getAllByText(LABEL_PATTERN).map((el) => el.textContent);

interface HarnessProps {
  variant?: MatrixVariant;
  searchTerm?: string;
  isModeOnlyActive?: boolean;
  cellDecorations?: Map<string, CellDecoration>;
  coveredIds?: string[];
}

// Loads the query the way AttackPatternsMatrix does, then renders the columns directly.
const ColumnsHarness = ({ variant, searchTerm = '', isModeOnlyActive = false, cellDecorations, coveredIds = [ZETA_ID] }: HarnessProps) => {
  const queryRef = useQueryLoading<AttackPatternsMatrixQuery>(attackPatternsMatrixQuery, {});
  const config = useMemo(() => getMatrixConfig(variant, false), [variant]);
  if (!queryRef) return null;
  return (
    <Suspense fallback={<span>loading</span>}>
      <AttackPatternsMatrixColumns
        queryRef={queryRef}
        config={config}
        attackPatterns={coveredIds.map((id) => ({ id }))}
        entityType="Report"
        searchTerm={searchTerm}
        handleAdd={vi.fn()}
        selectedKillChain="mitre-attack"
        isModeOnlyActive={isModeOnlyActive}
        cellDecorations={cellDecorations}
      />
    </Suspense>
  );
};

type RenderOptions = HarnessProps & {
  alphaSubs?: unknown[];
  resolver?: (operation: OperationDescriptor) => ReturnType<typeof MockPayloadGenerator.generate>;
};

const renderColumns = async ({ alphaSubs, resolver, ...props }: RenderOptions = {}) => {
  const rendered = testRender(<ColumnsHarness {...props} />);
  await act(async () => rendered.relayEnv.mock.resolveMostRecentOperation(resolver ?? matrixResolver(alphaSubs)));
  await screen.findAllByText(LABEL_PATTERN);
  return rendered;
};

describe('AttackPatternsMatrixColumns', () => {
  describe('default variant', () => {
    it('sorts techniques by name and shows plain names', async () => {
      await renderColumns();
      expect(labels()).toEqual(['Alpha', 'Zeta']);
    });

    it('keeps the current red badge background', async () => {
      const { container } = await renderColumns();
      const badge = container.querySelector('.MuiBadge-badge');
      expect(badge).not.toBeNull();
      // COLORS.BADGE in AttackPatternsMatrixColumns.tsx
      expect(getComputedStyle(badge as Element).backgroundColor).toBe('rgb(250, 94, 94)');
    });

    it('opens a menu with View and Add', async () => {
      const { user } = await renderColumns();
      await user.click(screen.getByText('Zeta'));
      expect(await screen.findByRole('menuitem', { name: 'View' })).toBeInTheDocument();
      expect(screen.getByRole('menuitem', { name: 'Add' })).toBeInTheDocument();
    });

    it('keeps sub-techniques in API order', async () => {
      const { user } = await renderColumns({ alphaSubs: UNORDERED_SUBS });
      await user.click(screen.getByRole('button', { name: 'Expand' }));
      await screen.findByText('Sub Z');
      expect(screen.getAllByText(/^Sub [AZ]$/).map((el) => el.textContent)).toEqual(['Sub Z', 'Sub A']);
    });

    it('shows grandchildren after expand, in depth-first order, indented by depth', async () => {
      const { user, container } = await renderColumns({ alphaSubs: NESTED_SUBS });
      await user.click(screen.getByRole('button', { name: 'Expand' }));
      await screen.findByText('Grand X');
      expect(screen.getAllByText(/^(Sub|Grand) [A-Z]$/).map((el) => el.textContent)).toEqual(['Sub B', 'Grand Y', 'Grand X', 'Sub A']);
      const paddingOf = (name: string) => parseFloat(getComputedStyle(screen.getByText(name).closest('[data-depth]') as Element).paddingLeft);
      expect(paddingOf('Grand X')).toBeGreaterThan(paddingOf('Sub B'));
      expect(paddingOf('Grand X')).toBe(paddingOf('Grand Y'));
      expect(container.querySelectorAll('[data-depth="2"]')).toHaveLength(2);
    });

    it('counts grandchildren in the badge', async () => {
      const { container } = await renderColumns({ alphaSubs: NESTED_SUBS, coveredIds: ['attack-pattern--grand-x'] });
      const badges = Array.from(container.querySelectorAll('.MuiBadge-badge')).map((b) => b.textContent);
      // 1 covered (the grandchild) out of 4 sub-techniques + the parent
      expect(badges).toContain('1/5');
    });

    it('renders leaf cells as non-button elements', async () => {
      await renderColumns();
      expect(screen.queryByRole('button', { name: 'Zeta' })).not.toBeInTheDocument();
    });
  });

  describe('investigation variant', () => {
    it('prefixes labels with the MITRE ID and sorts by it', async () => {
      await renderColumns({ variant: 'investigation' });
      expect(labels()).toEqual(['T1078 - Zeta', 'T1548 - Alpha']);
    });

    it('prefixes sub-technique labels with their MITRE ID', async () => {
      const { user } = await renderColumns({ variant: 'investigation' });
      await user.click(screen.getByRole('button', { name: 'Expand' }));
      expect(await screen.findByText('T1548.001 - Sub')).toBeInTheDocument();
    });

    it('sorts sub-techniques by MITRE ID', async () => {
      const { user } = await renderColumns({ variant: 'investigation', alphaSubs: UNORDERED_SUBS });
      await user.click(screen.getByRole('button', { name: 'Expand' }));
      await screen.findByText('T1548.001 - Sub A');
      expect(screen.getAllByText(/^T1548\.\d+ - Sub [AZ]$/).map((el) => el.textContent))
        .toEqual(['T1548.001 - Sub A', 'T1548.004 - Sub Z']);
    });

    it('sorts siblings only, keeping each grandchild under its parent', async () => {
      const { user } = await renderColumns({ variant: 'investigation', alphaSubs: NESTED_SUBS });
      await user.click(screen.getByRole('button', { name: 'Expand' }));
      await screen.findByText('T1548.002.001 - Grand X');
      expect(screen.getAllByText(/^T1548\.[\d.]+ - (Sub|Grand) [A-Z]$/).map((el) => el.textContent)).toEqual([
        'T1548.001 - Sub A',
        'T1548.002 - Sub B',
        'T1548.002.001 - Grand X',
        'T1548.002.002 - Grand Y',
      ]);
    });

    it('uses the neutral badge colours', async () => {
      const { container } = await renderColumns({ variant: 'investigation' });
      const style = getComputedStyle(container.querySelector('.MuiBadge-badge') as Element);
      expect(style.backgroundColor).toBe(resolveColor('var(--gray-800)'));
      expect(style.color).toBe(resolveColor('var(--gray-100)'));
    });

    it('opens a menu with View only, in a new tab', async () => {
      const { user } = await renderColumns({ variant: 'investigation' });
      await user.click(screen.getByText('T1078 - Zeta'));
      const view = await screen.findByRole('menuitem', { name: 'View' });
      expect(view).toHaveAttribute('target', '_blank');
      expect(screen.queryByRole('menuitem', { name: 'Add' })).not.toBeInTheDocument();
    });

    it('renders leaf cells as buttons', async () => {
      await renderColumns({ variant: 'investigation' });
      const cell = screen.getByRole('button', { name: 'T1078 - Zeta' });
      expect(cell.tagName).toBe('BUTTON');
      expect(cell).toHaveAttribute('type', 'button');
    });
  });

  describe('isModeOnlyActive', () => {
    it.each<[MatrixVariant | undefined, string]>([
      [undefined, 'Zeta'],
      ['investigation', 'T1078 - Zeta'],
    ])('shows only the used techniques (variant %s)', async (variant, expected) => {
      await renderColumns({ variant, isModeOnlyActive: true });
      expect(labels()).toEqual([expected]);
    });
  });

  describe('searchTerm', () => {
    // The search runs in the browser, on what the matrix query returns. A sub-technique is found through
    // subAttackPatternsSearchText only: the query does not fetch sub-technique descriptions.
    const resolveSearchable = (operation: OperationDescriptor) => MockPayloadGenerator.generate(operation, {
      AttackPatternsMatrix: () => ({
        attackPatternsOfPhases: [{
          kill_chain_id: 'phase-execution',
          kill_chain_name: 'mitre-attack',
          phase_name: 'execution',
          x_opencti_order: 1,
          attackPatterns: [
            { ...technique(ZETA_ID, 'Zeta', 'T1078'), description: 'Adversaries may obtain valid accounts' },
            {
              ...technique(ALPHA_ID, 'Alpha', 'T1548', DEFAULT_SUBS),
              subAttackPatternsSearchText: 'T1548.001 Sub Bypass the user account control prompt',
            },
          ],
        }],
      }),
    });

    it.each([
      ['a technique by name', 'alph', 'Alpha'],
      ['a technique by MITRE ID', 't1078', 'Zeta'],
      ['a technique by description', 'VALID ACCOUNTS', 'Zeta'],
      ['the parent of a sub-technique by its MITRE ID', 'T1548.001', 'Alpha'],
      ['the parent of a sub-technique by its description', 'account control prompt', 'Alpha'],
    ])('finds %s', async (_, searchTerm, expected) => {
      await renderColumns({ searchTerm, resolver: resolveSearchable });
      expect(labels()).toEqual([expected]);
    });

    it('shows no technique when nothing matches', async () => {
      const rendered = testRender(<ColumnsHarness searchTerm="no such technique" />);
      await act(async () => rendered.relayEnv.mock.resolveMostRecentOperation(resolveSearchable));
      expect(await screen.findByText('0 techniques')).toBeInTheDocument();
      expect(screen.queryAllByText(LABEL_PATTERN)).toEqual([]);
    });
  });
});

describe('AttackPatternsMatrixColumns cellDecorations', () => {
  const entities = (count: number) => Array.from({ length: count }, (_, i) => ({
    id: `entity-${i + 1}`,
    name: `Entity ${String(i + 1).padStart(2, '0')}`,
    entity_type: 'Malware',
  }));
  const decorations = (decoration: Partial<CellDecoration>, id = ZETA_ID) => new Map<string, CellDecoration>([
    [id, { linkedEntities: [], accessibleName: 'T1078 - Zeta, linked to 0 entities', ...decoration }],
  ]);
  const zetaCell = () => screen.getByRole('button', { name: /Zeta/ });

  it('applies fill and the dark label colour', async () => {
    await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ fill: 'var(--yellow-300)', textTone: 'dark' }),
    });
    expect(zetaCell()).toHaveStyle({ backgroundColor: resolveColor('var(--yellow-300)') });
    expect(screen.getByText('T1078 - Zeta')).toHaveStyle({ color: resolveColor('var(--black-1000)') });
  });

  it('keeps the default label colour when textTone is not dark', async () => {
    await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ fill: 'var(--yellow-300)' }),
    });
    expect(screen.getByText('T1078 - Zeta')).not.toHaveStyle({ color: resolveColor('var(--black-1000)') });
  });

  it('applies the border colour', async () => {
    await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ border: 'var(--border-elevation-default)' }),
    });
    // jsdom drops a `border-color: var(...)` shorthand from computed styles, so read the emitted rule instead.
    const emotionClass = Array.from(zetaCell().classList).find((name) => name.startsWith('css-'));
    const css = Array.from(document.querySelectorAll('style')).map((style) => style.textContent).join('');
    expect(css).toMatch(new RegExp(`\\.${emotionClass}\\{[^}]*border-color:var\\(--border-elevation-default\\)`));
  });

  it('uses accessibleName as the aria-label of the cell', async () => {
    await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ accessibleName: 'T1078 - Zeta, linked to 3 entities' }),
    });
    expect(screen.getByRole('button', { name: 'T1078 - Zeta, linked to 3 entities' })).toBeInTheDocument();
  });

  it('shows the title, 10 names and the overflow on hover', async () => {
    const { user } = await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ linkedEntities: entities(12) }),
    });
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
    await user.hover(zetaCell());
    const tooltip = await screen.findByRole('tooltip');
    expect(within(tooltip).getByText('Linked entities (12)')).toBeInTheDocument();
    expect(tooltip).toHaveTextContent('Entity 01, Entity 02, Entity 03, Entity 04, Entity 05, Entity 06, Entity 07, Entity 08, Entity 09, Entity 10 and 2 more');
    expect(tooltip).not.toHaveTextContent('Entity 11');
  });

  it('shows the same tooltip on keyboard focus', async () => {
    const { user } = await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ linkedEntities: entities(2) }),
    });
    await user.tab();
    expect(zetaCell()).toHaveFocus();
    const tooltip = await screen.findByRole('tooltip');
    expect(within(tooltip).getByText('Linked entities (2)')).toBeInTheDocument();
    expect(tooltip).toHaveTextContent('Entity 01, Entity 02');
  });

  it('shows no tooltip when there are no linked entities', async () => {
    const { user } = await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ border: 'var(--border-elevation-default)' }),
    });
    await user.hover(zetaCell());
    await act(async () => {
      await new Promise((resolve) => {
        setTimeout(resolve, 1000);
      });
    });
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });

  it('decorates a technique that has sub-techniques, on its summary', async () => {
    const { user } = await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({
        fill: 'var(--orange-400)',
        textTone: 'dark',
        accessibleName: 'T1548 - Alpha, linked to 1 entity',
        linkedEntities: entities(1),
      }, ALPHA_ID),
    });
    const summary = screen.getByRole('button', { name: 'T1548 - Alpha, linked to 1 entity' });
    expect(summary).toHaveStyle({ backgroundColor: resolveColor('var(--orange-400)') });
    expect(screen.getByText('T1548 - Alpha')).toHaveStyle({ color: resolveColor('var(--black-1000)') });
    await user.hover(summary);
    expect(within(await screen.findByRole('tooltip')).getByText('Linked entities (1)')).toBeInTheDocument();
  });

  it('decorates a sub-technique once its parent is expanded', async () => {
    const { user } = await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({
        fill: 'var(--red-400)',
        accessibleName: 'T1548.001 - Sub, linked to 1 entity',
      }, SUB_ID),
    });
    await user.click(screen.getByRole('button', { name: 'Expand' }));
    expect(await screen.findByRole('button', { name: 'T1548.001 - Sub, linked to 1 entity' }))
      .toHaveStyle({ backgroundColor: resolveColor('var(--red-400)') });
  });

  it('leaves undecorated cells unchanged', async () => {
    await renderColumns({
      variant: 'investigation',
      cellDecorations: decorations({ fill: 'var(--yellow-300)', accessibleName: 'T1548 - Alpha, linked to 0 entities' }, ALPHA_ID),
    });
    expect(zetaCell()).not.toHaveStyle({ backgroundColor: resolveColor('var(--yellow-300)') });
  });
});

describe('AttackPatternsMatrix', () => {
  // The matrix query returns every technique of the platform, on every load: its size is the load time of the
  // page for distant users. Sub-technique descriptions are already inside subAttackPatternsSearchText.
  it('does not ask for sub-technique descriptions', () => {
    const { relayEnv } = testRender(
      <AttackPatternsMatrix
        attackPatterns={[]}
        entityType="Report"
        selectedKillChain="mitre-attack"
        isModeOnlyActive={false}
      />,
    );
    const { text } = relayEnv.mock.getMostRecentOperation().request.node.params;
    const subSelection = text?.match(/subAttackPatterns\s*\{([^}]*)\}/)?.[1];
    expect(subSelection).toContain('attack_pattern_id');
    expect(subSelection).not.toMatch(/\bdescription\b/);
    expect(text).toContain('subAttackPatternsSearchText');
  });

  it('loads its own query and applies the variant when no queryRef is given', async () => {
    const { relayEnv, container } = testRender(
      <AttackPatternsMatrix
        attackPatterns={[{ id: ZETA_ID }]}
        entityType="Report"
        selectedKillChain="mitre-attack"
        isModeOnlyActive={false}
        variant="investigation"
        exportElementId="matrix-export"
      />,
    );
    await act(async () => relayEnv.mock.resolveMostRecentOperation(resolveMatrix));
    await screen.findAllByText(LABEL_PATTERN);
    expect(labels()).toEqual(['T1078 - Zeta', 'T1548 - Alpha']);
    expect(container.querySelector('#matrix-export')).not.toBeNull();
  });

  it('reuses a given queryRef without loading the query again', async () => {
    // The caller loads the query itself, without useQueryLoading, so any call to it comes from the matrix.
    const Preloaded = () => {
      const [queryRef, loadQuery] = useQueryLoader<AttackPatternsMatrixQuery>(attackPatternsMatrixQuery);
      useEffect(() => {
        loadQuery({});
      }, []);
      if (!queryRef) return null;
      return (
        <AttackPatternsMatrix
          queryRef={queryRef}
          attackPatterns={[{ id: ZETA_ID }]}
          entityType="Report"
          selectedKillChain="mitre-attack"
          isModeOnlyActive={false}
        />
      );
    };
    vi.mocked(useQueryLoading).mockClear();
    const { relayEnv } = testRender(<Preloaded />);
    await act(async () => relayEnv.mock.resolveMostRecentOperation(resolveMatrix));
    await screen.findAllByText(LABEL_PATTERN);
    expect(labels()).toEqual(['Alpha', 'Zeta']);
    expect(useQueryLoading).not.toHaveBeenCalled();
  });
});
