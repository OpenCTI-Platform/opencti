import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import DataTableColumnsPanel from './DataTableColumnsPanel';
import { useDataTableContext } from './DataTableContext';
import testRender from '../../../utils/tests/test-render';

vi.mock('./DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../i18n', () => ({
  useFormatter: () => ({
    t_i18n: (message: string, options?: { values?: Record<string, string> }) => Object.entries(options?.values ?? {})
      .reduce((text, [key, value]) => text.replace(`{${key}}`, value), message),
  }),
}));

describe('DataTableColumnsPanel', () => {
  const applyColumnsSelection = vi.fn();
  const resetColumns = vi.fn();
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
        confidence: { label: 'Confidence', isSortable: true },
      },
      defaultColumnIds: ['name', 'created', 'createdBy'],
      lockedColumnId: 'name',
      applyColumnsSelection,
      resetColumns,
      columnsScopeLabel: 'Reports',
      views: { activeViewId: 'default' },
      ...overrides,
    });
  };
  const renderPanel = () => testRender(<DataTableColumnsPanel anchorEl={document.body} onClose={onClose} />);

  beforeEach(() => {
    vi.clearAllMocks();
    mockContext();
  });

  it('does not tell the view, the tabs do', () => {
    renderPanel();
    expect(screen.queryByText(/^View:/)).not.toBeInTheDocument();
  });

  it('tells the list and that the columns are only for the user when the list has no views', () => {
    mockContext({ views: undefined });
    renderPanel();
    expect(screen.getByText('Reports · only for you')).toBeInTheDocument();
  });

  it('applies the columns displayed, in the displayed order, when the panel closes', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Author' }));
    expect(applyColumnsSelection).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    // A default column that is hidden keeps its place, to be shown again
    expect(applyColumnsSelection).toHaveBeenCalledWith([
      { id: 'name', visible: true },
      { id: 'created', visible: true },
      { id: 'createdBy', visible: false },
    ]);
    expect(onClose).toHaveBeenCalled();
  });

  it('adds an attribute of the list to the displayed columns, and goes back to the attributes that can be added when it is unchecked', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Assignees' }));
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(applyColumnsSelection).toHaveBeenCalledWith(expect.arrayContaining([{ id: 'objectAssignee', visible: true }]));

    applyColumnsSelection.mockClear();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Assignees' }));
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    // Back to the attributes that can be added: the list is what it was when the panel opened, nothing to apply
    expect(applyColumnsSelection).not.toHaveBeenCalled();
  });

  it('leaves the list as it is when the panel closes without a change, or with a change that is undone', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(applyColumnsSelection).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();
  });

  it('does not apply a change that was undone before the panel closed', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Author' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Author' }));
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(applyColumnsSelection).not.toHaveBeenCalled();
  });

  it('selects an attribute from the whole row, not only its checkbox, and a click on the checkbox toggles it once', () => {
    renderPanel();
    fireEvent.click(screen.getByText('Assignees'));
    expect(screen.getByRole('checkbox', { name: 'Assignees' })).toBeChecked();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Assignees' }));
    expect(screen.queryByRole('checkbox', { name: 'Assignees' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Assignees' })).not.toBeChecked();
    // The main column cannot be hidden, whatever is clicked
    fireEvent.click(screen.getByText('Name'));
    expect(screen.getByRole('checkbox', { name: 'Name' })).toBeChecked();
  });

  it('has no Apply or Cancel button', () => {
    renderPanel();
    expect(screen.queryByRole('button', { name: 'Apply' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
  });

  it('goes back to the default columns of the list with "Reset to default"', () => {
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Reset to default' }));
    expect(resetColumns).toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();
  });

  it('keeps the main column displayed', () => {
    renderPanel();
    expect(screen.getByRole('checkbox', { name: 'Name' })).toBeDisabled();
  });
});
