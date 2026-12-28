import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import DataTableHeaders from './DataTableHeaders';
import { useDataTableContext } from './DataTableContext';
import { DataTableVariant } from '../dataTableTypes';
import testRender from '../../../utils/tests/test-render';

vi.mock('./DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('./DataTableColumnsPanel', () => ({
  default: ({ onClose }: { onClose: () => void }) => <div role="dialog" aria-label="panel"><button type="button" onClick={onClose}>close panel</button></div>,
}));
// A header only opens its menu: the menu is what is tested here.
vi.mock('./DataTableHeader', () => ({
  SELECT_COLUMN_SIZE: 40,
  default: ({ column, setAnchorEl, setActiveColumn }: {
    column: { label: string };
    setAnchorEl: (element: HTMLElement) => void;
    setActiveColumn: (column: unknown) => void;
  }) => (
    <button
      type="button"
      onClick={(event) => {
        setActiveColumn(column);
        setAnchorEl(event.currentTarget);
      }}
    >
      {`menu of ${column.label}`}
    </button>
  ),
}));

const mockContext = (overrides: Record<string, unknown> = {}) => (useDataTableContext as Mock).mockReturnValue({
  columns: [{ id: 'name', label: 'Name', visible: true, isSortable: true, percentWidth: 100 }],
  setColumns: vi.fn(),
  useDataTableToggle: { selectAll: false, numberOfSelectedElements: 0, handleToggleSelectAll: vi.fn() },
  formatter: { t_i18n: (message: string) => message },
  availableFilterKeys: [],
  onAddFilter: vi.fn(),
  onSort: vi.fn(),
  startColumnWidth: 40,
  endsWithAction: false,
  variant: DataTableVariant.default,
  hasColumnsCatalog: true,
  storageKey: 'view-reports',
  useDataTablePaginationLocalStorage: { viewStorage: {} },
  ...overrides,
});

describe('DataTableHeaders: "+" at the end of the headers', () => {
  const plusButton = () => screen.queryByRole('button', { name: 'Columns' });

  beforeEach(() => {
    vi.clearAllMocks();
    mockContext({ endsWithAction: true });
  });

  it('opens the panel of the columns', () => {
    testRender(<DataTableHeaders dataTableToolBarComponent={null} />);
    expect(screen.queryByRole('dialog', { name: 'panel' })).not.toBeInTheDocument();
    fireEvent.click(plusButton()!);
    expect(screen.getByRole('dialog', { name: 'panel' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'close panel' }));
    expect(screen.queryByRole('dialog', { name: 'panel' })).not.toBeInTheDocument();
  });

  it('does not stick over the last column headers', () => {
    testRender(<DataTableHeaders dataTableToolBarComponent={null} />);
    expect(plusButton()!.parentElement).not.toHaveStyle({ position: 'sticky' });
  });

  it.each([
    ['the list has no attributes to add', { hasColumnsCatalog: false }],
    ['the table has no cell at the end of the headers', { endsWithAction: false }],
    ['the table is a compact one', { variant: DataTableVariant.inline }],
  ])('is not shown when %s', (_, overrides) => {
    mockContext({ endsWithAction: true, ...overrides });
    testRender(<DataTableHeaders dataTableToolBarComponent={null} />);
    expect(plusButton()).not.toBeInTheDocument();
  });
});

describe('DataTableHeaders: "Columns" action of the menu of a column', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockContext();
  });

  it('opens the panel of the columns and closes the menu', () => {
    testRender(<DataTableHeaders dataTableToolBarComponent={null} />);
    fireEvent.click(screen.getByRole('button', { name: 'menu of Name' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Columns' }));
    expect(screen.getByRole('dialog', { name: 'panel' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Sort Asc' })).not.toBeInTheDocument();
  });

  it.each([
    ['the list has no attributes to add', { hasColumnsCatalog: false }],
    ['the table is a compact one', { variant: DataTableVariant.inline }],
  ])('is not in the menu when %s', (_, overrides) => {
    mockContext(overrides);
    testRender(<DataTableHeaders dataTableToolBarComponent={null} />);
    fireEvent.click(screen.getByRole('button', { name: 'menu of Name' }));
    expect(screen.queryByRole('menuitem', { name: 'Columns' })).not.toBeInTheDocument();
  });
});
