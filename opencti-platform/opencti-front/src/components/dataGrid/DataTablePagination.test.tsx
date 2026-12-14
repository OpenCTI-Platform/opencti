import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { screen } from '@testing-library/react';
import DataTablePagination from './DataTablePagination';
import { useDataTableContext } from './components/DataTableContext';
import testRender from '../../utils/tests/test-render';

type MenuOption = { value: string; onClick?: () => void; nestedOptions?: { value: string; selected?: boolean }[] };

vi.mock('./components/DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('./components/DataTableColumnsPanel', () => ({ default: () => <div role="dialog" aria-label="panel" /> }));
// The menu itself is tested elsewhere: what is tested here is what the list gives it.
const menuOptions: { current: MenuOption[] } = { current: [] };
vi.mock('../nested_menu/NestedMenuButton', () => ({
  default: ({ options }: { options: MenuOption[] }) => {
    menuOptions.current = options;
    return null;
  },
}));

const columns = [
  { id: 'name', label: 'Name', visible: true },
  { id: 'created_at', label: 'Created', visible: false },
];
const mockContext = (overrides: Record<string, unknown> = {}) => (useDataTableContext as Mock).mockReturnValue({
  columns,
  setColumns: vi.fn(),
  onResetColumns: vi.fn(),
  hasColumnsCatalog: false,
  isColumnsCustomized: false,
  useDataTablePaginationLocalStorage: { viewStorage: {}, helpers: { handleAddProperty: vi.fn() } },
  ...overrides,
});
const renderPagination = () => testRender(<DataTablePagination page={1} setPage={vi.fn()} numberOfElements={{ original: 3, number: 3, symbol: '' }} />);
const columnsOption = () => menuOptions.current.find(({ value }) => value === 'menu-columns');

describe('DataTablePagination: the columns of a list', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    menuOptions.current = [];
  });

  it('keeps the submenu of the columns when the list has no attributes to add (the feature is off)', () => {
    mockContext({ hasColumnsCatalog: false });
    renderPagination();
    expect(columnsOption()?.onClick).toBeUndefined();
    expect(columnsOption()?.nestedOptions?.map(({ value, selected }) => [value, selected])).toEqual([['name', true], ['created_at', false]]);
    expect(screen.queryByTestId('columns-customized-dot')).not.toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'panel' })).not.toBeInTheDocument();
  });

  it('does not show the mark of customized columns without the feature, whatever the columns are', () => {
    mockContext({ hasColumnsCatalog: false, isColumnsCustomized: true });
    renderPagination();
    expect(screen.queryByTestId('columns-customized-dot')).not.toBeInTheDocument();
  });

  it('opens the panel instead of a submenu when the list has attributes to add', () => {
    mockContext({ hasColumnsCatalog: true, isColumnsCustomized: true });
    renderPagination();
    expect(columnsOption()?.nestedOptions).toBeUndefined();
    expect(columnsOption()?.onClick).toBeDefined();
    expect(screen.getByTestId('columns-customized-dot')).toBeInTheDocument();
  });
});
