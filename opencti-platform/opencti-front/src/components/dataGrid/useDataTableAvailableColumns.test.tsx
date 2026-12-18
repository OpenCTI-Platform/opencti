import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, render, renderHook } from '@testing-library/react';
import { RelayEnvironmentProvider } from 'react-relay';
import { createMockEnvironment } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import useHelper from '../../utils/hooks/useHelper';
import { UserContext } from '../../utils/hooks/useAuth';
import useDataTableAvailableColumns, { buildAvailableColumns } from './useDataTableAvailableColumns';
import type { DataTableProps } from './dataTableTypes';

vi.mock('../../utils/hooks/useHelper', () => ({ default: vi.fn() }));

const enableFeature = (enabled: boolean) => {
  (useHelper as Mock).mockReturnValue({ isFeatureEnable: (flag: string) => enabled && flag === 'DATATABLE_COLUMNS' });
};

const definitions = new Map([
  ['name', { filterKey: 'name', type: 'string', multiple: false, label: 'Name' }],
  ['capabilities', { filterKey: 'capabilities', type: 'vocabulary', multiple: true, label: 'Capabilities' }],
  ['first_seen', { filterKey: 'first_seen', type: 'date', multiple: false, label: 'First seen' }],
  ['killChainPhases', { filterKey: 'killChainPhases', type: 'id', multiple: true, label: 'Kill chain phases' }],
  ['objectLabel', { filterKey: 'objectLabel', type: 'id', multiple: true, label: 'Label' }],
  ['creator_id', { filterKey: 'creator_id', type: 'id', multiple: true, label: 'Creator' }],
  ['x_opencti_cf_review', { filterKey: 'x_opencti_cf_review', type: 'boolean', multiple: false, label: 'Needs review' }],
]) as never;
const defaultColumns: DataTableProps['dataColumns'] = { name: { percentWidth: 25, isSortable: true } };
// The attributes as the backend gives them: the lists can be sorted by some of them.
const attributes = (names: string[], sortable: string[] = []) => names.map((name) => ({ name, sortable: sortable.includes(name) }));
const helpers = {
  t_i18n: (s: string) => s,
  ftd: (d: string) => `day ${d}`,
  fsd: (d: string) => `day ${d}`,
  len: (n: number) => `${n * 100}`,
  wgt: (n: number) => `${n}`,
  lengthPrimaryUnit: 'cm',
  weightPrimaryUnit: 'kg',
};

describe('buildAvailableColumns', () => {
  const columns = buildAvailableColumns(
    attributes(['name', 'capabilities', 'first_seen', 'killChainPhases', 'objectLabel', 'creator_id', 'x_opencti_cf_review'], ['capabilities', 'first_seen', 'creator_id']),
    defaultColumns,
    definitions,
  );

  it('offers every attribute the backend gives but the default columns, loaded on demand', () => {
    expect(Object.keys(columns).sort()).toEqual(['capabilities', 'creator', 'first_seen', 'killChainPhases', 'objectLabel', 'x_opencti_cf_review']);
    expect(columns.capabilities).toMatchObject({ label: 'Capabilities', onDemandField: 'capabilities' });
    // The creators column reads the creator_id attribute.
    expect(columns.creator?.onDemandField).toBe('creator_id');
  });

  it('lets the list be sorted by a column only when the backend says the list can be sorted by its attribute', () => {
    expect(columns.capabilities?.isSortable).toBe(true);
    expect(columns.first_seen?.isSortable).toBe(true);
    // Sorted under the id of the column (creator), as the default columns are.
    expect(columns.creator?.isSortable).toBe(true);
    expect(columns.objectLabel?.isSortable).toBe(false);
    expect(columns.killChainPhases?.isSortable).toBe(false);
    expect(columns.x_opencti_cf_review?.isSortable).toBe(false);
  });

  it('keeps the registered column of an attribute: the table merges it in', () => {
    expect(columns.first_seen?.render).toBeUndefined();
    expect(columns.objectLabel?.render).toBeUndefined();
    expect(columns.creator?.render).toBeUndefined();
  });

  it('renders an attribute without a registered column from its type, and references by their names', () => {
    const capabilities = render(<>{columns.capabilities?.render?.({ capabilities: ['exfiltrates-data', 'persists-after-system-reboot'] }, helpers)}</>);
    expect(capabilities.container.textContent).toContain('exfiltrates-data, persists-after-system-reboot');
    const phases = render(<>{columns.killChainPhases?.render?.({ killChainPhases: [{ name: 'persistence' }, { name: 'execution' }] }, helpers)}</>);
    expect(phases.container.textContent).toContain('persistence, execution');
    const review = render(<>{columns.x_opencti_cf_review?.render?.({ x_opencti_cf_review: false }, helpers)}</>);
    expect(review.container.textContent).toContain('False');
  });

  it('shows the latest measure of a height or a weight in the units of the user, with its date', () => {
    const measures = buildAvailableColumns(attributes(['height', 'weight']), {}, definitions);
    const height = render(<>{measures.height?.render?.({ height: { measure: 1.8, date_seen: '2024-03-01' } }, helpers)}</>);
    expect(height.container.textContent).toContain('180 cm (day 2024-03-01)');
    const weight = render(<>{measures.weight?.render?.({ weight: { measure: 75 } }, helpers)}</>);
    expect(weight.container.textContent).toContain('75 kg');
    const none = render(<>{measures.height?.render?.({ height: null }, helpers)}</>);
    expect(none.container.textContent).not.toContain('cm');
  });

  it('labels a custom field with the label of its definition, even when the filter schema of the session does not know it', () => {
    const labelled = buildAvailableColumns([{ name: 'x_opencti_cf_test', label: 'TEST', sortable: false }], {}, definitions);
    expect(labelled.x_opencti_cf_test?.label).toBe('TEST');
  });

  it('does not offer twice an attribute the list shows in a default column of another id', () => {
    const withPhaseColumn = buildAvailableColumns(attributes(['killChainPhases']), { killChainPhase: { percentWidth: 10 } }, definitions);
    expect(withPhaseColumn).toEqual({});
  });
});

describe('useDataTableAvailableColumns', () => {
  let environment: RelayMockEnvironment;
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <RelayEnvironmentProvider environment={environment}>
      <UserContext.Provider value={{ schema: { filterKeysSchema: new Map([['Malware', definitions]]) } } as never}>
        {children}
      </UserContext.Provider>
    </RelayEnvironmentProvider>
  );

  beforeEach(() => {
    vi.resetAllMocks();
    environment = createMockEnvironment();
  });

  it('asks the backend for the attributes of the type without making the list wait', async () => {
    enableFeature(true);
    const { result } = renderHook(() => useDataTableAvailableColumns('Malware', defaultColumns), { wrapper });
    // The default columns are there at once.
    expect(Object.keys(result.current.dataColumns)).toEqual(['name']);
    expect(result.current.availableColumns).toBeUndefined();
    expect(result.current.isLoading).toBe(true);
    const operation = environment.mock.getMostRecentOperation();
    expect(operation.request.variables).toEqual({ entityType: 'Malware' });

    await act(async () => {
      environment.mock.resolve(operation, { data: { dataTableAttributes: attributes(['name', 'capabilities'], ['capabilities']) } });
    });
    expect(result.current.isLoading).toBe(false);
    expect(Object.keys(result.current.availableColumns ?? {})).toEqual(['capabilities']);
    expect(result.current.availableColumns?.capabilities?.isSortable).toBe(true);
  });

  it('keeps the default columns only when the backend cannot give the attributes', async () => {
    enableFeature(true);
    const { result } = renderHook(() => useDataTableAvailableColumns('Malware', defaultColumns), { wrapper });
    await act(async () => {
      environment.mock.rejectMostRecentOperation(new Error('network'));
    });
    expect(result.current.isLoading).toBe(false);
    expect(result.current.availableColumns).toBeUndefined();
  });

  it('gives the panel of the columns without attribute to add to a default list when the backend cannot give the attributes', async () => {
    enableFeature(true);
    const { result } = renderHook(() => useDataTableAvailableColumns('Malware', defaultColumns, true), { wrapper });
    await act(async () => {
      environment.mock.rejectMostRecentOperation(new Error('network'));
    });
    expect(result.current.isLoading).toBe(false);
    expect(result.current.availableColumns).toEqual({});
  });

  it('gives the panel of the columns, without attribute to add, to a list that is not of one entity type', () => {
    enableFeature(true);
    const list = renderHook(() => useDataTableAvailableColumns(undefined, defaultColumns, true), { wrapper });
    expect(list.result.current.availableColumns).toEqual({});
    expect(list.result.current.isLoading).toBe(false);
    expect(environment.mock.getAllOperations()).toHaveLength(0);
    enableFeature(false);
    const disabled = renderHook(() => useDataTableAvailableColumns(undefined, defaultColumns, true), { wrapper });
    expect(disabled.result.current.availableColumns).toBeUndefined();
  });

  it('asks nothing without the feature, or for a list that is not of one type of entity', () => {
    enableFeature(false);
    const disabled = renderHook(() => useDataTableAvailableColumns('Malware', defaultColumns), { wrapper });
    expect(disabled.result.current).toEqual({ dataColumns: defaultColumns, availableColumns: undefined, isLoading: false });
    enableFeature(true);
    const noType = renderHook(() => useDataTableAvailableColumns(undefined, defaultColumns), { wrapper });
    expect(noType.result.current.availableColumns).toBeUndefined();
    expect(noType.result.current.isLoading).toBe(false);
    expect(environment.mock.getAllOperations()).toHaveLength(0);
  });
});
