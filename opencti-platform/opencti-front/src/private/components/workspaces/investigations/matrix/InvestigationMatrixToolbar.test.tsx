import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import testRender from '../../../../../utils/tests/test-render';
import InvestigationMatrixToolbar, { type InvestigationMatrixToolbarProps } from './InvestigationMatrixToolbar';
import { DEFAULT_INVESTIGATION_MATRIX_SETTINGS } from './investigationMatrixSettings';
import type { InvestigationAttackPattern } from './investigationMatrixUtils';
import { DEFAULT_MATRIX_FILTERS, type InvestigationMatrixFilters, type MatrixFilterOptions } from './matrixFilters';
import { useInvestigationMatrixFilterActions } from './useInvestigationMatrixFilterActions';

// The row is as wide as each test sets it.
const row = vi.hoisted(() => ({ width: 2000 }));
vi.mock('../../../../../utils/hooks/useResizeObserver', () => ({ default: () => ({ width: row.width, height: 54 }) }));

const granted = vi.hoisted(() => ({ value: true }));
vi.mock('../../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../utils/hooks/useGranted')>()),
  default: () => granted.value,
}));

const imageExport = vi.hoisted(() => ({
  options: [{ key: 'dark:bg', label: 'Dark (with background)' }],
  exporting: false,
  exportImage: vi.fn(),
}));
vi.mock('./useMatrixImageExport', () => ({ useMatrixImageExport: () => imageExport }));

// The platform search behind the field is not what these tests are about.
vi.mock('@components/common/form/EntitySelect', () => ({
  default: ({ label, disabled }: { label: string; disabled?: boolean }) => <input aria-label={label} disabled={disabled} />,
}));

const HEATMAP_LABEL = 'Displays heat map of attack pattern use';
const POSTURE_LABEL = 'Compare with my security posture';

const outside = (count: number): InvestigationAttackPattern[] => Array.from({ length: count }, (_, index) => ({
  id: `attack-pattern--${index}`,
  name: String.fromCharCode(65 + index),
  x_mitre_id: `T${1001 + index}`,
}));

const renderToolbar = (props: Partial<InvestigationMatrixToolbarProps> = {}) => {
  const element = (
    <InvestigationMatrixToolbar
      outsideKillChain={[]}
      killChains={['mitre-attack']}
      killChain="mitre-attack"
      settings={DEFAULT_INVESTIGATION_MATRIX_SETTINGS}
      onSettingsChange={vi.fn()}
      onSecurityPlatformsChange={vi.fn()}
      isEmpty={false}
      hasScores
      heatmapOn={false}
      heatMax={4}
      exportName="Investigation - Matrix view"
      {...props}
    />
  );
  return { element, ...testRender(element) };
};

const toolbar = () => screen.getByRole('toolbar', { name: 'Matrix toolbar' });

const WHOLE_YEAR = { interval: [new Date('2026-01-01T00:00:00.000Z'), new Date('2027-01-01T00:00:00.000Z')] as [Date, Date], values: [] };
const NO_FILTER_OPTIONS: MatrixFilterOptions = { entityTypes: [], relationshipTypes: [], markings: [], authors: [], linkedEntities: [], datedLinks: [] };

// The filter buttons as the matrix builds them, drawn by the real toolbar.
const FilteredToolbar = ({ options, filters = DEFAULT_MATRIX_FILTERS, frequencyMax = 4 }: {
  options: MatrixFilterOptions;
  filters?: InvestigationMatrixFilters;
  frequencyMax?: number;
}) => {
  const filterActions = useInvestigationMatrixFilterActions({
    options,
    timeRange: WHOLE_YEAR,
    frequency: { value: 1, max: frequencyMax },
    filters,
    onChange: vi.fn(),
    onClear: vi.fn(),
    timeRangeOpen: false,
    onToggleTimeRange: vi.fn(),
  });
  return (
    <InvestigationMatrixToolbar
      outsideKillChain={[]}
      killChains={['mitre-attack']}
      killChain="mitre-attack"
      settings={DEFAULT_INVESTIGATION_MATRIX_SETTINGS}
      onSettingsChange={vi.fn()}
      onSecurityPlatformsChange={vi.fn()}
      isEmpty={false}
      hasScores
      heatmapOn={false}
      heatMax={4}
      exportName="Investigation - Matrix view"
      filterActions={filterActions}
    />
  );
};

const TYPE_DESCRIPTION = 'Choose which linked entity types and relationship types (uses, indicates, contains) count towards the heatmap.';
const LINKED_ENTITY_DESCRIPTION = 'Count only the threat actors, intrusion sets, reports and other entities you pick. With none picked, all of them count.';
const FREQUENCY_DESCRIPTION = 'Hide the techniques linked to fewer entities than the minimum you set, counted after the other filters.';
const TIME_RANGE_DESCRIPTION = 'Count only the relationships dated within the range you set.';
const MARKING_DESCRIPTION = 'Count only the data with the markings you keep.';
const AUTHOR_DESCRIPTION = 'Count only the data from the authors you keep.';
const CLEAR_DESCRIPTION = 'Remove every filter set on the Matrix view and show the whole matrix again.';

describe('InvestigationMatrixToolbar', () => {
  beforeEach(() => {
    // The labelled pinned parts (display, heatmap) take 205 px, the posture field 200 px; nothing else is measured.
    // At 700 px the posture fits and the export does not; at 500 px neither does.
    // A spy, restored after each test: deleting the getter would leave the next test files of the worker without it.
    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function offsetWidth(this: HTMLElement) {
      if (this.getAttribute('data-toolbar-action') === 'posture') return 200;
      if (this.hasAttribute('data-toolbar-pinned') && this.getAttribute('aria-label')) return 205;
      return 0;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    row.width = 2000;
    granted.value = true;
    imageExport.exporting = false;
  });

  it('shows the matrix controls and none of the graph-only tools', () => {
    renderToolbar();
    const bar = toolbar();
    expect(within(bar).getByRole('combobox', { name: 'Kill chain' })).toHaveTextContent('mitre-attack');
    expect(within(bar).getByRole('button', { name: 'Display only used techniques' })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: HEATMAP_LABEL })).toBeInTheDocument();
    expect(within(bar).getByRole('textbox', { name: POSTURE_LABEL })).toBeInTheDocument();
    expect(within(bar).getByRole('button', { name: 'Export to image' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Zoom in|Fit the whole graph|Keyboard shortcuts|Add an entity/ })).toBeNull();
    expect(screen.queryByRole('searchbox')).toBeNull();
  });

  it('counts the attack patterns outside the kill chain and lists them by T-code on hover', async () => {
    const { user } = renderToolbar({ outsideKillChain: outside(12) });
    const note = within(toolbar()).getByText('12 attack patterns not shown');
    await user.hover(note);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toHaveTextContent('Outside the selected kill chain (12)');
    expect(tooltip).toHaveTextContent('T1001 - A');
    expect(tooltip).toHaveTextContent('T1010 - J');
    expect(tooltip).not.toHaveTextContent('T1011 - K');
    expect(tooltip).toHaveTextContent('and 2 more');
  });

  it('adds the attack patterns hidden by the filters to the note, as a count only on hover', async () => {
    const { user } = renderToolbar({ outsideKillChain: outside(30), hiddenByFilters: 12 });
    const note = within(toolbar()).getByText('42 attack patterns not shown');
    await user.hover(note);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toHaveTextContent('Outside the selected kill chain (30)');
    expect(tooltip).toHaveTextContent('T1001 - A');
    expect(tooltip).toHaveTextContent('and 20 more');
    expect(tooltip).toHaveTextContent('Hidden by filters (12)');
    // The filter group comes after the kill chain group and its names.
    expect(tooltip.textContent?.indexOf('Hidden by filters')).toBeGreaterThan(tooltip.textContent?.indexOf('and 20 more') ?? Infinity);
  });

  it('shows the note for the attack patterns hidden by the filters alone', async () => {
    const { user } = renderToolbar({ hiddenByFilters: 1 });
    const note = within(toolbar()).getByText('1 attack pattern not shown');
    await user.hover(note);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toHaveTextContent('Hidden by filters (1)');
    expect(tooltip).not.toHaveTextContent('Outside the selected kill chain');
  });

  it('leaves the filter group out of the note when the filters hide nothing', async () => {
    const { user } = renderToolbar({ outsideKillChain: outside(2), hiddenByFilters: 0 });
    await user.hover(within(toolbar()).getByText('2 attack patterns not shown'));
    expect(await screen.findByRole('tooltip')).not.toHaveTextContent('Hidden by filters');
  });

  it('draws the note after every control, pushed right: its count changing moves no control', () => {
    renderToolbar({ hiddenByFilters: 3 });
    const note = within(toolbar()).getByText('3 attack patterns not shown');
    const controls = within(toolbar()).getAllByRole('button').filter((button) => !note.contains(button));
    controls.forEach((control) => expect(control.compareDocumentPosition(note) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy());
    expect(note.closest('[data-toolbar-pinned]')).toHaveStyle({ marginLeft: 'auto' });
  });

  it('keeps "More actions" next to the note, both on the right', () => {
    row.width = 500;
    renderToolbar({ hiddenByFilters: 3 });
    expect(within(toolbar()).getByRole('button', { name: 'More actions' })).toBeInTheDocument();
    const pinnedStyles = Array.from(toolbar().querySelectorAll<HTMLElement>(':scope > [data-toolbar-pinned]'))
      .map((part) => part.style.marginLeft);
    // One part takes the free space: two would share it, and the note would float mid-row.
    expect(pinnedStyles.filter((margin) => margin === 'auto')).toHaveLength(1);
  });

  it('shows no note when every attack pattern is in the kill chain', () => {
    renderToolbar();
    expect(screen.queryByText(/not shown/)).toBeNull();
  });

  it('shows the legend only while the heatmap is on', () => {
    const { rerender, element } = renderToolbar();
    expect(screen.queryByRole('img', { name: /Technique usage scale/ })).toBeNull();
    rerender(React.cloneElement(element, { heatmapOn: true }));
    expect(within(toolbar()).getByRole('img', { name: 'Technique usage scale, 1 to 4' })).toBeInTheDocument();
    expect(within(toolbar()).getByRole('button', { name: HEATMAP_LABEL })).toHaveAttribute('aria-pressed', 'true');
  });

  it('turns the heatmap on and off from its toggle', async () => {
    const onSettingsChange = vi.fn();
    const { user } = renderToolbar({ onSettingsChange });
    await user.click(within(toolbar()).getByRole('button', { name: HEATMAP_LABEL }));
    expect(onSettingsChange).toHaveBeenCalledWith({ heatmap: true });
  });

  it('expands and collapses every sub-technique list from its toggle, after "only used"', async () => {
    const onSettingsChange = vi.fn();
    const { user } = renderToolbar({ onSettingsChange });
    const expand = within(toolbar()).getByRole('button', { name: 'Expand all' });
    expect(expand).toHaveAttribute('aria-pressed', 'false');
    const onlyUsed = within(toolbar()).getByRole('button', { name: 'Display only used techniques' });
    expect(onlyUsed.compareDocumentPosition(expand) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await user.click(expand);
    expect(onSettingsChange).toHaveBeenCalledWith({ expandAll: true });
  });

  it('keeps its label and shows as pressed while they are expanded', async () => {
    const onSettingsChange = vi.fn();
    const { user } = renderToolbar({ onSettingsChange, settings: { ...DEFAULT_INVESTIGATION_MATRIX_SETTINGS, expandAll: true } });
    const expand = within(toolbar()).getByRole('button', { name: 'Expand all' });
    expect(expand).toHaveAttribute('aria-pressed', 'true');
    await user.click(expand);
    expect(onSettingsChange).toHaveBeenCalledWith({ expandAll: false });
  });

  it('disables the heatmap without scores and says why', async () => {
    const { user } = renderToolbar({ hasScores: false });
    const toggle = within(toolbar()).getByRole('button', { name: HEATMAP_LABEL });
    expect(toggle).toHaveAttribute('aria-disabled', 'true');
    await user.hover(toggle);
    expect(await screen.findByRole('tooltip')).toHaveTextContent('No attack pattern is linked to an entity in this investigation');
  });

  it('disables the security posture without attack patterns and says why, in the row and in "More actions"', async () => {
    const reason = 'No attack pattern in this investigation';
    const { user, rerender, element } = renderToolbar({ isEmpty: true });
    const posture = within(toolbar()).getByRole('button', { name: POSTURE_LABEL });
    expect(posture).toHaveAttribute('aria-disabled', 'true');
    expect(posture).toHaveAccessibleDescription(reason);

    row.width = 500;
    rerender(element);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const item = await screen.findByRole('menuitem', { name: new RegExp(POSTURE_LABEL) });
    expect(item).toHaveAttribute('aria-disabled', 'true');
    expect(item).toHaveTextContent(reason);
  });

  it('moves export then posture to "More actions" when the row shrinks, the posture as a submenu', async () => {
    const { user, rerender, element } = renderToolbar();
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();

    row.width = 700;
    rerender(element);
    expect(within(toolbar()).queryByRole('button', { name: 'Export to image' })).toBeNull();
    expect(within(toolbar()).getByRole('textbox', { name: POSTURE_LABEL })).toBeInTheDocument();

    row.width = 500;
    rerender(element);
    expect(within(toolbar()).queryByRole('textbox', { name: POSTURE_LABEL })).toBeNull();
    // Pinned whatever the room.
    expect(within(toolbar()).getByRole('combobox', { name: 'Kill chain' })).toBeInTheDocument();
    expect(within(toolbar()).getByRole('button', { name: HEATMAP_LABEL })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'More actions' }));
    expect(await screen.findByRole('menuitem', { name: 'Export to image' })).toBeInTheDocument();
    await user.click(screen.getByRole('menuitem', { name: POSTURE_LABEL }));
    expect(await screen.findByRole('textbox', { name: POSTURE_LABEL })).toBeInTheDocument();
  });

  it('offers the image export only to a user allowed to export', () => {
    granted.value = false;
    renderToolbar();
    expect(screen.queryByRole('button', { name: 'Export to image' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();
  });

  it('lists the image options of each theme and exports the one chosen', async () => {
    const { user } = renderToolbar();
    await user.click(within(toolbar()).getByRole('button', { name: 'Export to image' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Dark (with background)' }));
    expect(imageExport.exportImage).toHaveBeenCalledWith('dark:bg');
  });

  it('lists the filters with what each does, disabled ones saying why', async () => {
    const { user, rerender } = testRender(
      <FilteredToolbar
        options={{
          ...NO_FILTER_OPTIONS,
          entityTypes: ['Intrusion-Set'],
          relationshipTypes: ['uses'],
          authors: [{ id: 'identity--acme', name: 'ACME' }],
        }}
      />,
    );
    const filters = within(toolbar()).getByRole('group', { name: 'Filters' });
    const tooltipOf = async (name: string) => {
      const button = within(filters).getByRole('button', { name });
      await user.hover(button);
      const text = (await screen.findByRole('tooltip')).textContent;
      await user.unhover(button);
      // Closed before the next one opens.
      await user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull());
      return text;
    };

    expect(within(filters).getAllByRole('button').map((button) => button.getAttribute('aria-label'))).toEqual([
      'Filter by type', 'Filter by linked entity', 'Filter by frequency', 'Time range', 'Filter by marking', 'Filter by author', 'Clear all filters',
    ]);
    // Enabled: the name, then what the filter does.
    expect(await tooltipOf('Filter by type')).toBe(`Filter by type${TYPE_DESCRIPTION}`);
    expect(await tooltipOf('Filter by linked entity')).toBe(`Filter by linked entity${LINKED_ENTITY_DESCRIPTION}`);
    expect(await tooltipOf('Filter by frequency')).toBe(`Filter by frequency${FREQUENCY_DESCRIPTION}`);
    expect(await tooltipOf('Time range')).toBe(`Time range${TIME_RANGE_DESCRIPTION}`);
    expect(await tooltipOf('Filter by author')).toBe(`Filter by author${AUTHOR_DESCRIPTION}`);
    expect(await tooltipOf('Filter by marking')).toBe(`Filter by marking${MARKING_DESCRIPTION}`);
    // Disabled: the name, then why, instead of what it does.
    expect(within(filters).getByRole('button', { name: 'Clear all filters' })).toHaveAttribute('aria-disabled', 'true');
    expect(await tooltipOf('Clear all filters')).toBe('Clear all filtersNo filter is active');

    // Without any scoring link, the six filters have nothing to act on, for one same reason.
    rerender(<FilteredToolbar options={NO_FILTER_OPTIONS} />);
    const noLink = 'No attack pattern is linked to an entity in this investigation';
    for (const name of ['Filter by type', 'Filter by linked entity', 'Filter by frequency', 'Time range', 'Filter by marking', 'Filter by author']) {
      expect(within(filters).getByRole('button', { name })).toHaveAttribute('aria-disabled', 'true');
      expect(await tooltipOf(name)).toBe(`${name}${noLink}`);
    }

    rerender(
      <FilteredToolbar
        options={{ ...NO_FILTER_OPTIONS, entityTypes: ['Intrusion-Set'] }}
        filters={{ ...DEFAULT_MATRIX_FILTERS, disabledEntityTypes: ['Intrusion-Set'], timeRange: ['2026-03-01T00:00:00.000Z', '2026-06-01T00:00:00.000Z'] }}
      />,
    );
    expect(await tooltipOf('Clear all filters')).toBe(`Clear all filters${CLEAR_DESCRIPTION}`);
    // Both ends moved inside the full range the matrix gives.
    expect(within(filters).getAllByText('2 in use')).toHaveLength(1);
  });

  it('disables the frequency filter while no technique is linked to more than one entity, and says why', async () => {
    const options = { ...NO_FILTER_OPTIONS, entityTypes: ['Intrusion-Set'], relationshipTypes: ['uses' as const] };
    const { user, rerender } = testRender(<FilteredToolbar options={options} frequencyMax={1} />);
    const frequency = within(toolbar()).getByRole('button', { name: 'Filter by frequency' });
    expect(frequency).toHaveAttribute('aria-disabled', 'true');
    await user.hover(frequency);
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Filter by frequencyNo technique is linked to more than one entity');
    await user.unhover(frequency);

    rerender(<FilteredToolbar options={options} frequencyMax={2} />);
    expect(within(toolbar()).getByRole('button', { name: 'Filter by frequency' })).not.toHaveAttribute('aria-disabled');
  });

  it('disables the image export while one runs', () => {
    imageExport.exporting = true;
    renderToolbar();
    expect(within(toolbar()).getByRole('button', { name: 'Export to image' })).toHaveAttribute('aria-disabled', 'true');
    expect(screen.getByText('Export in progress')).toBeInTheDocument();
  });
});
