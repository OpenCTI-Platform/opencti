import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import DataTableViewTabs from './DataTableViewTabs';
import { useDataTableContext } from '../../components/DataTableContext';
import useAuth from '../../../../utils/hooks/useAuth';
import testRender from '../../../../utils/tests/test-render';
import { useDataTableSavedFilters } from './DataTableSavedFiltersMenuItems';

vi.mock('../../components/DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));
vi.mock('../../../i18n', () => ({
  useFormatter: () => ({
    t_i18n: (message: string, options?: { values?: Record<string, unknown> }) => Object.entries(options?.values ?? {})
      .reduce((text, [key, value]) => text.replace(`{${key}}`, String(value)), message),
  }),
}));
// The saved filters of the list have their own tests
vi.mock('./DataTableSavedFiltersMenuItems', () => ({ default: () => null, useDataTableSavedFilters: vi.fn(() => []) }));

const member = (memberId: string) => ({ id: memberId, member_id: memberId, name: memberId, entity_type: 'User', access_right: 'admin' });
const SHARED_VIEW = { id: 'v2', name: 'CERT weekly digest', creator_id: 'someone', authorizedMembers: [member('someone'), member('me')] };
// A view whose tab is closed: it is only in the menu of all the views
const CLOSED_VIEW = { id: 'v3', name: 'Old hunt', creator_id: 'me', authorizedMembers: [member('me')] };
const PRIVATE_VIEW = { id: 'v1', name: 'Daily triage', creator_id: 'me', authorizedMembers: [member('me')] };

describe('DataTableViewTabs', () => {
  const openView = vi.fn();
  const createView = vi.fn();
  const renameView = vi.fn();
  const startRename = vi.fn();
  const mockViews = (overrides: Record<string, unknown> = {}) => {
    (useDataTableContext as Mock).mockReturnValue({
      columnsCatalog: {},
      views: {
        activeViewId: 'default',
        tabIds: ['default', 'v1', 'v2'],
        views: [PRIVATE_VIEW, SHARED_VIEW],
        isViewModified: () => false,
        isActiveModified: false,
        changes: { filters: false, columnsAdded: [], columnsRemoved: [], columnsReordered: false, sort: false, pageSize: false },
        canManage: () => true,
        canShare: true,
        isSaving: false,
        renamingViewId: undefined,
        openView,
        createView,
        renameView,
        startRename,
        setDefault: vi.fn(),
        closeViewTab: vi.fn(),
        openDialog: vi.fn(),
        duplicateView: vi.fn(),
        moveTabBy: vi.fn(),
        getViewLink: () => 'http://localhost/reports?dtview=v1',
        ...overrides,
      },
    });
  };

  beforeEach(() => {
    vi.clearAllMocks();
    (useAuth as Mock).mockReturnValue({ me: { id: 'me' } });
    (useDataTableSavedFilters as Mock).mockReturnValue([]);
    mockViews();
  });

  it('has no tabs for a list without views', () => {
    (useDataTableContext as Mock).mockReturnValue({ views: undefined });
    testRender(<DataTableViewTabs />);
    expect(screen.queryByRole('tablist')).not.toBeInTheDocument();
  });

  it('shows the default view and the pinned views as tabs in their order, the open one being selected', () => {
    mockViews({ activeViewId: 'v1', activeView: PRIVATE_VIEW });
    testRender(<DataTableViewTabs />);
    expect(screen.getAllByRole('tab').map((tab) => tab.getAttribute('aria-label') ?? tab.textContent))
      .toEqual(['Default view', 'Daily triage', 'CERT weekly digest', 'New view']);
    expect(screen.getByRole('tab', { name: /Daily triage/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('has no menu tab: the views whose tab is closed are found in "All views", the view that is open being the only one ticked', () => {
    const closed = { id: 'v3', name: 'Old hunt', creator_id: 'me', authorizedMembers: [member('me')] };
    mockViews({ activeViewId: 'v1', activeView: PRIVATE_VIEW, views: [PRIVATE_VIEW, SHARED_VIEW, closed] });
    testRender(<DataTableViewTabs />);
    expect(screen.getAllByRole('tab').map((tab) => tab.getAttribute('aria-label') ?? tab.textContent))
      .toEqual(['Default view', 'Daily triage', 'CERT weekly digest', 'New view']);
    fireEvent.keyDown(screen.getByRole('button', { name: 'All views' }), { key: 'Enter' });
    expect(screen.getByRole('menuitem', { name: /Daily triage/ })).toHaveAttribute('aria-current', 'true');
    expect(screen.getByRole('menuitem', { name: /CERT weekly digest/ })).not.toHaveAttribute('aria-current');
    expect(screen.getByRole('menuitem', { name: /Old hunt/ })).not.toHaveAttribute('aria-current');
    fireEvent.click(screen.getByRole('menuitem', { name: /Old hunt/ }));
    expect(openView).toHaveBeenCalledWith('v3');
  });

  it('shows the icon of the shared views in "All views", and no title for the views of the user', () => {
    const sharedByMe = { ...PRIVATE_VIEW, id: 'v4', name: 'Mine shared', authorizedMembers: [member('me'), member('other')] };
    mockViews({ views: [PRIVATE_VIEW, sharedByMe, SHARED_VIEW, CLOSED_VIEW] });
    testRender(<DataTableViewTabs />);
    fireEvent.keyDown(screen.getByRole('button', { name: 'All views' }), { key: 'Enter' });
    expect(screen.queryByText('My views')).not.toBeInTheDocument();
    expect(screen.getByText('Shared with me')).toBeInTheDocument();
    const icon = (name: RegExp) => within(screen.getByRole('menuitem', { name })).queryByLabelText('Shared');
    expect(icon(/CERT weekly digest/)).toBeInTheDocument();
    expect(icon(/Mine shared/)).toBeInTheDocument();
    expect(icon(/Daily triage/)).not.toBeInTheDocument();
  });

  it('keeps the tabs where they are when another view is opened', () => {
    const order = () => screen.getAllByRole('tab').map((tab) => tab.getAttribute('aria-label') ?? tab.textContent);
    mockViews({ activeViewId: 'default' });
    const { unmount } = testRender(<DataTableViewTabs />);
    const before = order();
    unmount();
    mockViews({ activeViewId: 'v2', activeView: SHARED_VIEW });
    testRender(<DataTableViewTabs />);
    expect(order()).toEqual(before);
  });

  it('reaches every tab, and the "+", with the Tab key: all of them are stops, not only the open one', () => {
    mockViews({ activeViewId: 'v1', activeView: PRIVATE_VIEW });
    testRender(<DataTableViewTabs />);
    screen.getAllByRole('tab').forEach((tab) => expect(tab).toHaveAttribute('tabindex', '0'));
    expect(screen.getAllByRole('tab')).toHaveLength(4);
  });

  it('does not open a view when its tab is only reached: it opens on Enter or Space, or a click', () => {
    testRender(<DataTableViewTabs />);
    fireEvent.focus(screen.getByRole('tab', { name: /CERT weekly digest/ }));
    expect(openView).not.toHaveBeenCalled();
  });

  it('opens a view when its tab is clicked: the drag of the tabs cancels the mouse down, which would open it otherwise', () => {
    testRender(<DataTableViewTabs />);
    fireEvent.click(screen.getByRole('tab', { name: /CERT weekly digest/ }));
    expect(openView).toHaveBeenCalledWith('v2');
  });

  it('creates a view at once with the "+" tab, without opening anything else', () => {
    testRender(<DataTableViewTabs />);
    fireEvent.mouseDown(screen.getByRole('tab', { name: 'New view' }), { button: 0 });
    expect(createView).toHaveBeenCalledTimes(1);
    expect(openView).not.toHaveBeenCalled();
  });

  it('cannot create a view while another one is being saved', () => {
    mockViews({ isSaving: true });
    testRender(<DataTableViewTabs />);
    expect(screen.getByRole('tab', { name: 'New view' })).toBeDisabled();
  });

  it('moves a tab with the keyboard: Alt + Shift + the arrows, and not with the arrows alone', () => {
    const moveTabBy = vi.fn();
    mockViews({ moveTabBy });
    testRender(<DataTableViewTabs />);
    const tab = screen.getByRole('tab', { name: /CERT weekly digest/ });
    fireEvent.keyDown(tab, { key: 'ArrowLeft', altKey: true, shiftKey: true });
    expect(moveTabBy).toHaveBeenLastCalledWith('v2', -1);
    fireEvent.keyDown(tab, { key: 'ArrowRight', altKey: true, shiftKey: true });
    expect(moveTabBy).toHaveBeenLastCalledWith('v2', 1);
    moveTabBy.mockClear();
    fireEvent.keyDown(tab, { key: 'ArrowLeft' });
    expect(moveTabBy).not.toHaveBeenCalled();
  });

  it('shows with a group icon the views of somebody else, whose members the user cannot see, and the ones the user shared', () => {
    const mine = { ...PRIVATE_VIEW, id: 'v3', name: 'Mine alone' };
    const sharedByMe = { ...PRIVATE_VIEW, id: 'v4', name: 'Mine shared', authorizedMembers: [member('me'), member('other')] };
    const notMyMembers = { ...SHARED_VIEW, authorizedMembers: [] };
    mockViews({ tabIds: ['default', 'v2', 'v3', 'v4'], views: [notMyMembers, mine, sharedByMe] });
    testRender(<DataTableViewTabs />);
    const icon = (name: RegExp) => within(screen.getByRole('tab', { name })).queryByTestId('GroupOutlinedIcon');
    expect(icon(/CERT weekly digest/)).toBeInTheDocument();
    expect(icon(/Mine shared/)).toBeInTheDocument();
    expect(icon(/Mine alone/)).not.toBeInTheDocument();
  });

  it('marks the tabs of the views that have changes not saved', () => {
    mockViews({ isViewModified: (viewId: string) => viewId === 'v1' || viewId === 'default' });
    testRender(<DataTableViewTabs />);
    expect(within(screen.getByRole('tab', { name: /Daily triage/ })).getByRole('img', { name: 'Unsaved changes' })).toBeInTheDocument();
    expect(within(screen.getByRole('tab', { name: /Default view/ })).getByRole('img', { name: 'Unsaved changes' })).toBeInTheDocument();
    expect(within(screen.getByRole('tab', { name: /CERT weekly digest/ })).queryByRole('img', { name: 'Unsaved changes' })).not.toBeInTheDocument();
  });

  it('lets the name of a new view be typed in its tab: Enter keeps it', () => {
    mockViews({ renamingViewId: 'v1' });
    testRender(<DataTableViewTabs />);
    const input = screen.getByRole('textbox', { name: 'View name' });
    expect(input).toHaveValue('Daily triage');
    fireEvent.change(input, { target: { value: 'Morning triage' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(renameView).toHaveBeenCalledWith('v1', 'Morning triage');
  });

  it('keeps the name of the view on Escape, and commits only once', () => {
    mockViews({ renamingViewId: 'v1' });
    testRender(<DataTableViewTabs />);
    const input = screen.getByRole('textbox', { name: 'View name' });
    fireEvent.change(input, { target: { value: 'Something else' } });
    fireEvent.keyDown(input, { key: 'Escape' });
    fireEvent.blur(input);
    expect(renameView).toHaveBeenCalledTimes(1);
    expect(renameView).toHaveBeenCalledWith('v1', 'Daily triage');
  });

  it('renames a view the user manages by double clicking its tab, and not one the user cannot manage', () => {
    const { unmount } = testRender(<DataTableViewTabs />);
    fireEvent.doubleClick(screen.getByRole('tab', { name: /Daily triage/ }));
    expect(startRename).toHaveBeenCalledWith('v1');
    unmount();
    startRename.mockClear();
    mockViews({ canManage: () => false });
    testRender(<DataTableViewTabs />);
    fireEvent.doubleClick(screen.getByRole('tab', { name: /Daily triage/ }));
    expect(startRename).not.toHaveBeenCalled();
  });

  it('has no "All views" when every view is a tab and the list has no saved filter: there is nothing more to find', () => {
    testRender(<DataTableViewTabs />);
    expect(screen.queryByRole('button', { name: 'All views' })).not.toBeInTheDocument();
  });

  it('has no "All views" for a list with only one view, which is open', () => {
    mockViews({ tabIds: ['default', 'v1'], views: [PRIVATE_VIEW] });
    testRender(<DataTableViewTabs />);
    expect(screen.queryByRole('button', { name: 'All views' })).not.toBeInTheDocument();
  });

  it('keeps "All views" for the only view of the list when its tab is closed: it is the way to open it again', () => {
    mockViews({ tabIds: ['default'], views: [PRIVATE_VIEW] });
    testRender(<DataTableViewTabs />);
    expect(screen.getByRole('button', { name: 'All views' })).toBeInTheDocument();
  });

  it('keeps "All views" for the saved filters of the list, which are only there', () => {
    (useDataTableSavedFilters as Mock).mockReturnValue([{ id: 's1', name: 'Alice test', filters: '{}' }]);
    testRender(<DataTableViewTabs />);
    expect(screen.getByRole('button', { name: 'All views' })).toBeInTheDocument();
  });

  it('has no actions on the default view when it is the one the user opens first: there would be nothing in its menu', () => {
    testRender(<DataTableViewTabs />);
    expect(within(screen.getByRole('tab', { name: /Default view/ })).queryByRole('button', { name: 'View actions' })).not.toBeInTheDocument();
    fireEvent.keyDown(screen.getByRole('tab', { name: /Default view/ }), { key: 'ArrowDown' });
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });

  it('offers to open the default view first again from its tab when the user opens another view first', () => {
    const setDefault = vi.fn();
    mockViews({ defaultViewId: 'v1', setDefault });
    testRender(<DataTableViewTabs />);
    fireEvent.keyDown(within(screen.getByRole('tab', { name: /Default view/ })).getByRole('button', { name: 'View actions' }), { key: 'Enter' });
    expect(screen.getAllByRole('menuitem').map((item) => item.textContent)).toEqual(['Set as my default view']);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Set as my default view' }));
    expect(setDefault).toHaveBeenCalledWith(undefined);
  });

  describe('menus', () => {
    // The ⌄ inside a tab: the actions on the view of that tab
    const openActionsOf = (tabName: RegExp) => {
      const button = within(screen.getByRole('tab', { name: tabName })).getByRole('button', { name: 'View actions' });
      fireEvent.keyDown(button, { key: 'Enter' });
    };
    const open = (name: string) => fireEvent.keyDown(screen.getByRole('button', { name }), { key: 'Enter' });

    it('opens the actions of the open view from the button after its tab, with delete for a view the user manages', () => {
      mockViews({ activeViewId: 'v1', activeView: PRIVATE_VIEW });
      testRender(<DataTableViewTabs />);
      openActionsOf(/Daily triage/);
      expect(screen.getByRole('menuitem', { name: 'Rename' })).toBeInTheDocument();
      expect(screen.getByRole('menuitem', { name: 'Share view' })).toBeInTheDocument();
      expect(screen.getByRole('menuitem', { name: 'Copy link' })).toBeInTheDocument();
      expect(screen.getByRole('menuitem', { name: 'Delete view' })).toBeInTheDocument();
    });

    it('offers no rename, share or delete on a view the user cannot manage', () => {
      mockViews({ activeViewId: 'v2', activeView: SHARED_VIEW, canManage: () => false });
      testRender(<DataTableViewTabs />);
      openActionsOf(/CERT weekly digest/);
      expect(screen.getByRole('menuitem', { name: 'Copy link' })).toBeInTheDocument();
      expect(screen.queryByRole('menuitem', { name: 'Rename' })).not.toBeInTheDocument();
      expect(screen.queryByRole('menuitem', { name: 'Delete view' })).not.toBeInTheDocument();
    });

    it('opens the actions of a tab without opening its view first, and acts on that view', () => {
      mockViews({ activeViewId: 'default' });
      const openDialog = vi.fn();
      mockViews({ activeViewId: 'default', openDialog });
      testRender(<DataTableViewTabs />);
      openActionsOf(/Daily triage/);
      fireEvent.click(screen.getByRole('menuitem', { name: 'Delete view' }));
      expect(openDialog).toHaveBeenCalledWith({ type: 'delete', viewId: 'v1' });
      expect(openView).not.toHaveBeenCalled();
    });

    it('closes the tab without deleting the view, and shows the deletion in the color of the errors', () => {
      const closeViewTab = vi.fn();
      mockViews({ closeViewTab });
      testRender(<DataTableViewTabs />);
      openActionsOf(/Daily triage/);
      expect(screen.getByRole('menuitem', { name: 'Delete view' }).getAttribute('style')).toContain('var(--color-feedback-error-primary)');
      fireEvent.click(screen.getByRole('menuitem', { name: 'Close tab' }));
      expect(closeViewTab).toHaveBeenCalledWith('v1');
    });

    it('duplicates a view from its tab, also a view the user cannot manage', () => {
      const duplicateView = vi.fn();
      mockViews({ duplicateView, canManage: () => false });
      testRender(<DataTableViewTabs />);
      openActionsOf(/CERT weekly digest/);
      fireEvent.click(screen.getByRole('menuitem', { name: 'Duplicate view' }));
      expect(duplicateView).toHaveBeenCalledWith('v2');
    });

    it('opens the actions from the keyboard with the arrow down on a tab', () => {
      testRender(<DataTableViewTabs />);
      fireEvent.keyDown(screen.getByRole('tab', { name: /Daily triage/ }), { key: 'ArrowDown' });
      expect(screen.getByRole('menuitem', { name: 'Copy link' })).toBeInTheDocument();
    });

    it('does not open the view of a tab when an action of its menu is chosen', () => {
      testRender(<DataTableViewTabs />);
      openActionsOf(/Daily triage/);
      fireEvent.click(screen.getByRole('menuitem', { name: 'Copy link' }));
      expect(openView).not.toHaveBeenCalled();
    });

    it('deletes a view from its row in "All views", without opening it, and only a view the user manages', () => {
      const openDialog = vi.fn();
      mockViews({ openDialog, views: [PRIVATE_VIEW, SHARED_VIEW, CLOSED_VIEW], canManage: (view?: { id: string }) => view?.id === 'v1' });
      testRender(<DataTableViewTabs />);
      open('All views');
      expect(within(screen.getByRole('menuitem', { name: /CERT weekly digest/ })).queryByRole('button', { name: 'Delete view' })).not.toBeInTheDocument();
      fireEvent.click(within(screen.getByRole('menuitem', { name: /Daily triage/ })).getByRole('button', { name: 'Delete view' }));
      expect(openDialog).toHaveBeenCalledWith({ type: 'delete', viewId: 'v1' });
      expect(openView).not.toHaveBeenCalled();
    });

    it('deletes a view from its row in "All views" with the Delete key', () => {
      const openDialog = vi.fn();
      mockViews({ openDialog, views: [PRIVATE_VIEW, SHARED_VIEW, CLOSED_VIEW] });
      testRender(<DataTableViewTabs />);
      open('All views');
      fireEvent.keyDown(screen.getByRole('menuitem', { name: /Daily triage/ }), { key: 'Delete' });
      expect(openDialog).toHaveBeenCalledWith({ type: 'delete', viewId: 'v1' });
    });

    it('lists the views of the user and the ones shared with the user in "All views"', () => {
      mockViews({ views: [PRIVATE_VIEW, SHARED_VIEW, CLOSED_VIEW] });
      testRender(<DataTableViewTabs />);
      open('All views');
      expect(screen.getByRole('menuitem', { name: /Daily triage/ })).toBeInTheDocument();
      expect(screen.getByText('Shared with me')).toBeInTheDocument();
      fireEvent.click(screen.getByRole('menuitem', { name: /CERT weekly digest/ }));
      expect(openView).toHaveBeenCalledWith('v2');
    });
  });

  it('shows what is changed and saves it from the row of the tabs', () => {
    mockViews({ isActiveModified: true, activeViewId: 'v1', activeView: PRIVATE_VIEW, changes: { filters: true, columnsAdded: [], columnsRemoved: [], columnsReordered: false, sort: false, pageSize: false } });
    testRender(<DataTableViewTabs />);
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save as new view' })).toBeInTheDocument();
  });
});
