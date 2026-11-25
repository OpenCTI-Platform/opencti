import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { usePreloadedQuery } from 'react-relay';
import DataTableViewsSection from './DataTableViewsSection';
import { useDataTableContext } from '../components/DataTableContext';
import useAuth from '../../../utils/hooks/useAuth';
import useGranted from '../../../utils/hooks/useGranted';
import useDataTableViewActions from './useDataTableViewActions';
import testRender from '../../../utils/tests/test-render';

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  usePreloadedQuery: vi.fn(),
}));
vi.mock('../../../utils/hooks/useQueryLoading', () => ({ useQueryLoadingWithLoadQuery: () => [{}] }));
vi.mock('../components/DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));
vi.mock('../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/hooks/useGranted')>()),
  default: vi.fn(),
}));
vi.mock('./useDataTableViewActions', () => ({ default: vi.fn() }));
vi.mock('../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));

const node = (id: string, name: string, creatorId: string, columns: { id: string; visible: boolean }[]) => ({
  id,
  name,
  scope: 'view-reports',
  columns: JSON.stringify(columns.map((column) => ({ ...column, percentWidth: 20 }))),
  order_by: null,
  order_mode: null,
  creator_id: creatorId,
  currentUserAccessRight: 'admin',
  authorizedMembers: [{ id: `member-${creatorId}`, name: `Owner of ${name}`, entity_type: 'User', access_right: 'admin', member_id: creatorId }],
});
const views = [
  node('own', 'My own view', 'me', [{ id: 'name', visible: true }, { id: 'created', visible: true }]),
  node('shared', 'Team view', 'someone', [{ id: 'name', visible: true }, { id: 'created', visible: true }]),
];
const sameAsViews = [{ id: 'name', visible: true }, { id: 'created', visible: true }];
const changed = [{ id: 'name', visible: true }, { id: 'created', visible: false }];

const sectionProps = (props: Partial<React.ComponentProps<typeof DataTableViewsSection>> = {}) => ({
  selectedViewId: undefined,
  draft: sameAsViews,
  onSelect: vi.fn(),
  onSaved: vi.fn(),
  onDeleted: vi.fn(),
  ...props,
});
const renderSection = (props: Partial<React.ComponentProps<typeof DataTableViewsSection>> = {}) => testRender(
  <DataTableViewsSection {...sectionProps(props)} />,
);

describe('DataTableViewsSection', () => {
  const addView = vi.fn();
  const updateView = vi.fn();
  const editView = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    (usePreloadedQuery as Mock).mockReturnValue({ dataTableViews: { edges: views.map((view) => ({ node: view })) } });
    (useAuth as Mock).mockReturnValue({ me: { id: 'me' } });
    (useGranted as Mock).mockReturnValue(false);
    (useDataTableViewActions as Mock).mockReturnValue({ addView, updateView, editView, deleteView: vi.fn(), isSaving: false, isDeleting: false });
    (useDataTableContext as Mock).mockReturnValue({
      columnsCatalog: { name: { isSortable: true }, created: { isSortable: true }, objectAssignee: {} },
      defaultColumnIds: ['name', 'created'],
      lockedColumnId: 'name',
      getColumnsConfig: (selection: { id: string; visible: boolean }[]) => selection.map((column) => ({ ...column, percentWidth: 20 })),
      useDataTablePaginationLocalStorage: { localStorageKey: 'view-reports' },
    });
  });

  it('shows the default view and only the way to save a new one when no view is chosen', () => {
    renderSection();
    expect(screen.getByRole('combobox', { name: 'View' })).toHaveTextContent('Default view');
    expect(screen.getByRole('button', { name: 'Save as new view' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update view' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete view' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit view' })).not.toBeInTheDocument();
    expect(screen.queryByText('Modified')).not.toBeInTheDocument();
  });

  it('shows the chosen view, and lets its creator update it only once the columns changed', () => {
    const { rerender } = renderSection({ selectedViewId: 'own' });
    expect(screen.getByRole('combobox', { name: 'View' })).toHaveTextContent('My own view');
    expect(screen.getByRole('button', { name: 'Update view' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete view' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Edit view' })).toBeInTheDocument();
    expect(screen.queryByText('Modified')).not.toBeInTheDocument();

    rerender(<DataTableViewsSection {...sectionProps({ selectedViewId: 'own', draft: changed })} />);
    expect(screen.getByText('Modified')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Update view' })).toBeEnabled();
  });

  it('does not let a user manage the view of someone else without the capability to share views', () => {
    renderSection({ selectedViewId: 'shared', draft: changed });
    expect(screen.getByRole('combobox', { name: 'View' })).toHaveTextContent('Team view · Owner of Team view');
    expect(screen.getByText('Modified')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Update view' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete view' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit view' })).not.toBeInTheDocument();
    // the columns of the panel can still be saved as a new view of the user: a copy of the shared one
    expect(screen.getByRole('button', { name: 'Save as new view' })).toBeInTheDocument();
  });

  it('lets a user who can share views manage the view of someone else', () => {
    (useGranted as Mock).mockReturnValue(true);
    renderSection({ selectedViewId: 'shared', draft: changed });
    expect(screen.getByRole('button', { name: 'Update view' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Delete view' })).toBeInTheDocument();
  });

  it('renames the view from the edit dialog, without touching the columns of the panel', async () => {
    editView.mockImplementation((_id: string, _changes: unknown, onCompleted: () => void) => onCompleted());
    const onSaved = vi.fn();
    renderSection({ selectedViewId: 'own', draft: changed, onSaved });
    fireEvent.click(screen.getByRole('button', { name: 'Edit view' }));
    expect(screen.getByLabelText('Name')).toHaveValue('My own view');
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Renamed view' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(editView).toHaveBeenCalledWith('own', { name: 'Renamed view', authorizedMembers: undefined }, expect.any(Function)));
    expect(updateView).not.toHaveBeenCalled();
    expect(onSaved).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
  });

  it('does not save anything when the edit dialog is saved without a change', async () => {
    renderSection({ selectedViewId: 'own' });
    fireEvent.click(screen.getByRole('button', { name: 'Edit view' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
    expect(editView).not.toHaveBeenCalled();
  });

  it('updates the view with the columns of the panel, then tells it is saved', () => {
    const onSaved = vi.fn();
    updateView.mockImplementation((_id: string, _content: unknown, onCompleted: () => void) => onCompleted());
    renderSection({ selectedViewId: 'own', draft: changed, onSaved });
    fireEvent.click(screen.getByRole('button', { name: 'Update view' }));
    expect(updateView).toHaveBeenCalledTimes(1);
    const [id, content] = updateView.mock.calls[0];
    expect(id).toEqual('own');
    expect(JSON.parse(content.columns)).toEqual([{ id: 'name', visible: true, percentWidth: 20 }, { id: 'created', visible: false, percentWidth: 20 }]);
    expect(onSaved).toHaveBeenCalledWith('own');
  });

  it('saves the columns of the panel as a new view with the name given', async () => {
    const onSaved = vi.fn();
    addView.mockImplementation((_name: string, _content: unknown, _members: unknown, onCompleted: (view: { id: string }) => void) => onCompleted({ id: 'created-id' }));
    renderSection({ draft: changed, draftSort: { sortBy: 'created', orderAsc: false }, onSaved });
    fireEvent.click(screen.getByRole('button', { name: 'Save as new view' }));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: ' Weekly review ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(addView).toHaveBeenCalledTimes(1));
    const [name, content, members] = addView.mock.calls[0];
    expect(members).toBeUndefined();
    expect(name).toEqual('Weekly review');
    expect(content.order_by).toEqual('created');
    expect(content.order_mode).toEqual('desc');
    expect(onSaved).toHaveBeenCalledWith('created-id');
  });

  it('does not save the sort of a column the list cannot sort on', async () => {
    addView.mockImplementation(() => undefined);
    renderSection({ draftSort: { sortBy: 'objectAssignee', orderAsc: true } });
    fireEvent.click(screen.getByRole('button', { name: 'Save as new view' }));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'No sort' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(addView).toHaveBeenCalled());
    const [, content] = addView.mock.calls[0];
    expect(content.order_by).toBeUndefined();
    expect(content.order_mode).toBeUndefined();
  });
});
