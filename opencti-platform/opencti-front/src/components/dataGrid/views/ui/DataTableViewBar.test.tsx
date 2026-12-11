import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import DataTableViewBar from './DataTableViewBar';
import { useDataTableContext } from '../../components/DataTableContext';
import testRender from '../../../../utils/tests/test-render';

vi.mock('../../components/DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));

const NO_CHANGES = { filters: false, columnsAdded: [], columnsRemoved: [], columnsReordered: false, sort: false, pageSize: false };

describe('DataTableViewBar', () => {
  const resetView = vi.fn();
  const saveAsNewView = vi.fn();
  const saveView = vi.fn();

  const mockViews = (overrides: Record<string, unknown> = {}) => {
    (useDataTableContext as Mock).mockReturnValue({
      columnsCatalog: { confidence: { label: 'Confidence' } },
      views: {
        activeViewId: 'v1',
        activeView: { id: 'v1', name: 'Daily triage' },
        isActiveModified: true,
        changes: { ...NO_CHANGES, filters: true },
        canManage: () => true,
        isSaving: false,
        resetView,
        saveAsNewView,
        saveView,
        ...overrides,
      },
    });
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockViews();
  });

  it('is not shown without views, or while the view has no change', () => {
    (useDataTableContext as Mock).mockReturnValue({ views: undefined, columnsCatalog: {} });
    const { container } = testRender(<DataTableViewBar />);
    expect(container).toBeEmptyDOMElement();
    mockViews({ isActiveModified: false });
    expect(testRender(<DataTableViewBar />).container).toBeEmptyDOMElement();
  });

  it('lets a user who manages the view save it, save it as a new view, or go back to what is saved', () => {
    testRender(<DataTableViewBar />);
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(saveView).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Save as new view' }));
    expect(saveAsNewView).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(resetView).toHaveBeenCalled();
  });

  it('only offers a new view for the default view, and for a view the user cannot manage', () => {
    mockViews({ activeViewId: 'default', activeView: undefined });
    const { unmount } = testRender(<DataTableViewBar />);
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save as new view' })).toBeInTheDocument();
    unmount();
    mockViews({ canManage: () => false });
    testRender(<DataTableViewBar />);
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save as new view' })).toBeInTheDocument();
  });

  it('cannot save a view twice at once', () => {
    mockViews({ isSaving: true });
    testRender(<DataTableViewBar />);
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });
});
