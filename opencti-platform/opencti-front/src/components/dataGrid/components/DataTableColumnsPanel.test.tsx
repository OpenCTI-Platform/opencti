import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import DataTableColumnsPanel from './DataTableColumnsPanel';
import { useDataTableContext } from './DataTableContext';
import testRender from '../../../utils/tests/test-render';

vi.mock('./DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));

type SectionProps = {
  selectedViewId?: string;
  onSelect: (view?: unknown) => void;
  onSaved: (viewId: string) => void;
  onDeleted: (viewId: string) => void;
};
// The views section has its own tests: here it only lets the panel receive what a user does in it.
const VIEW = {
  id: 'view-1',
  name: 'Weekly review',
  columns: JSON.stringify([
    { id: 'name', visible: true, percentWidth: 30 },
    { id: 'objectAssignee', visible: true, percentWidth: 15 },
    { id: 'created', visible: true, percentWidth: 12 },
    { id: 'createdBy', visible: false, percentWidth: 10 },
  ]),
  order_by: 'created',
  order_mode: 'asc',
};
vi.mock('../views/DataTableViewsSection', () => ({
  default: ({ selectedViewId, onSelect, onSaved, onDeleted }: SectionProps) => (
    <div>
      <span data-testid="selected-view">{selectedViewId ?? 'none'}</span>
      <button type="button" onClick={() => onSelect(VIEW)}>pick view</button>
      <button type="button" onClick={() => onSelect(undefined)}>pick default</button>
      <button type="button" onClick={() => onSaved('view-2')}>view saved</button>
      <button type="button" onClick={() => onDeleted('view-1')}>view deleted</button>
    </div>
  ),
}));

const LIST_KEY = 'view-reports';
const ACTIVE_KEY = `${LIST_KEY}_activeDataTableView`;

describe('DataTableColumnsPanel', () => {
  const applyColumnsSelection = vi.fn();
  const resetColumns = vi.fn();
  const handleSort = vi.fn();
  const onClose = vi.fn();

  const mockContext = (overrides: Record<string, unknown> = {}) => {
    (useDataTableContext as Mock).mockReturnValue({
      columns: [
        { id: 'select', visible: true },
        { id: 'name', visible: true },
        { id: 'created', visible: true },
        { id: 'createdBy', visible: true },
      ],
      columnsCatalog: {
        name: { label: 'Name', isSortable: true },
        created: { label: 'Creation date', isSortable: true },
        createdBy: { label: 'Author', isSortable: true },
        objectAssignee: { label: 'Assignees', isSortable: false },
      },
      defaultColumnIds: ['name', 'created', 'createdBy'],
      lockedColumnId: 'name',
      applyColumnsSelection,
      resetColumns,
      columnsScopeLabel: 'Reports',
      isViewsAvailable: true,
      useDataTablePaginationLocalStorage: {
        localStorageKey: LIST_KEY,
        helpers: { handleSort },
        viewStorage: { sortBy: 'name', orderAsc: true },
      },
      ...overrides,
    });
  };
  const renderPanel = () => testRender(<DataTableColumnsPanel anchorEl={document.body} onClose={onClose} />);
  const applyButton = () => screen.getByRole('button', { name: 'Apply' });

  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    mockContext();
  });

  it('loads the columns of a view in the panel, and only applies them with "Apply"', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'pick view' }));
    expect(screen.getByTestId('selected-view')).toHaveTextContent('view-1');
    expect(applyColumnsSelection).not.toHaveBeenCalled();
    expect(handleSort).not.toHaveBeenCalled();

    fireEvent.click(applyButton());
    expect(applyColumnsSelection).toHaveBeenCalledWith([
      { id: 'name', visible: true },
      { id: 'objectAssignee', visible: true },
      { id: 'created', visible: true },
      { id: 'createdBy', visible: false },
    ]);
    expect(handleSort).toHaveBeenCalledWith('created', true);
    expect(window.localStorage.getItem(ACTIVE_KEY)).toEqual('view-1');
    expect(onClose).toHaveBeenCalled();
  });

  it('does not apply the sort of a view on a column the list cannot sort on', () => {
    mockContext({ columnsCatalog: { name: { isSortable: true }, created: { isSortable: false }, createdBy: {}, objectAssignee: {} } });
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'pick view' }));
    fireEvent.click(applyButton());
    expect(applyColumnsSelection).toHaveBeenCalled();
    expect(handleSort).not.toHaveBeenCalled();
  });

  it('goes back to the default columns, and forgets the view, when the default view is chosen', () => {
    window.localStorage.setItem(ACTIVE_KEY, 'view-1');
    renderPanel();
    expect(screen.getByTestId('selected-view')).toHaveTextContent('view-1');
    fireEvent.click(screen.getByRole('button', { name: 'pick default' }));
    expect(screen.getByTestId('selected-view')).toHaveTextContent('none');
    fireEvent.click(applyButton());
    expect(applyColumnsSelection).toHaveBeenCalledWith([
      { id: 'name', visible: true },
      { id: 'created', visible: true },
      { id: 'createdBy', visible: true },
    ]);
    expect(window.localStorage.getItem(ACTIVE_KEY)).toBeNull();
  });

  it('shows the view applied before when it is opened again', () => {
    window.localStorage.setItem(ACTIVE_KEY, 'view-1');
    renderPanel();
    expect(screen.getByTestId('selected-view')).toHaveTextContent('view-1');
  });

  it('applies the columns of the panel when a view has been saved, and remembers it', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'view saved' }));
    expect(applyColumnsSelection).toHaveBeenCalled();
    expect(window.localStorage.getItem(ACTIVE_KEY)).toEqual('view-2');
    expect(onClose).toHaveBeenCalled();
  });

  it('forgets a view that has been deleted', () => {
    window.localStorage.setItem(ACTIVE_KEY, 'view-1');
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'view deleted' }));
    expect(screen.getByTestId('selected-view')).toHaveTextContent('none');
    expect(window.localStorage.getItem(ACTIVE_KEY)).toBeNull();
    expect(applyColumnsSelection).not.toHaveBeenCalled();
  });

  it('forgets the view when the columns are reset to the default ones', () => {
    window.localStorage.setItem(ACTIVE_KEY, 'view-1');
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Reset to default' }));
    expect(resetColumns).toHaveBeenCalled();
    expect(window.localStorage.getItem(ACTIVE_KEY)).toBeNull();
  });

  it('has no views when the list cannot save them', () => {
    window.localStorage.setItem(ACTIVE_KEY, 'view-1');
    mockContext({ isViewsAvailable: false });
    renderPanel();
    expect(screen.queryByTestId('selected-view')).not.toBeInTheDocument();
    fireEvent.click(applyButton());
    expect(applyColumnsSelection).toHaveBeenCalled();
    // the remembered view is not read nor written
    expect(window.localStorage.getItem(ACTIVE_KEY)).toEqual('view-1');
  });
});
