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
  (useHelper as Mock).mockReturnValue({ isFeatureEnable: (flag: string) => enabled && flag === 'DATATABLE_VIEWS' });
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
const helpers = { t_i18n: (s: string) => s, ftd: (d: string) => `day ${d}` };

describe('buildAvailableColumns', () => {
  const columns = buildAvailableColumns(
    ['name', 'capabilities', 'first_seen', 'killChainPhases', 'objectLabel', 'creator_id', 'x_opencti_cf_review'],
    defaultColumns,
    definitions,
  );

  it('offers every attribute the backend gives but the default columns, loaded on demand and not sortable', () => {
    expect(Object.keys(columns).sort()).toEqual(['capabilities', 'creator', 'first_seen', 'killChainPhases', 'objectLabel', 'x_opencti_cf_review']);
    Object.values(columns).forEach((column) => expect(column.isSortable).toBe(false));
    expect(columns.capabilities).toMatchObject({ label: 'Capabilities', typeLabel: 'Enum', onDemandField: 'capabilities' });
    // The creators column reads the creator_id attribute.
    expect(columns.creator?.onDemandField).toBe('creator_id');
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

  it('does not offer twice an attribute the list shows in a default column of another id', () => {
    const withPhaseColumn = buildAvailableColumns(['killChainPhases'], { killChainPhase: { percentWidth: 10 } }, definitions);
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
      environment.mock.resolve(operation, { data: { dataTableAttributes: ['name', 'capabilities'] } });
    });
    expect(result.current.isLoading).toBe(false);
    expect(Object.keys(result.current.availableColumns ?? {})).toEqual(['capabilities']);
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
