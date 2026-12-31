import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { screen } from '@testing-library/react';
import DataTableHeader from './DataTableHeader';
import { useDataTableContext } from './DataTableContext';
import { DataTableColumn, DataTableVariant } from '../dataTableTypes';
import testRender from '../../../utils/tests/test-render';

vi.mock('./DataTableContext', () => ({ useDataTableContext: vi.fn() }));

const TITLE = 'Processing status';
const column = { id: 'x_opencti_workflow_id', label: TITLE, visible: true, isSortable: true, percentWidth: 10 } as DataTableColumn;

const renderHeader = (isActive = false) => testRender(
  <DataTableHeader
    column={column}
    setAnchorEl={vi.fn()}
    isActive={isActive}
    setActiveColumn={vi.fn()}
    sortBy={false}
    orderAsc={false}
  />,
);

describe('DataTableHeader', () => {
  beforeEach(() => {
    (useDataTableContext as Mock).mockReturnValue({
      columns: [column],
      availableFilterKeys: [],
      onSort: vi.fn(),
      variant: DataTableVariant.default,
      formatter: { t_i18n: (message: string) => message },
      tableWidthState: [1000, vi.fn()],
      useDataTablePaginationLocalStorage: { viewStorage: {} },
    });
  });

  it('ends a title that does not fit with an ellipsis', () => {
    renderHeader();
    expect(screen.getByText(TITLE)).toHaveStyle({ overflow: 'hidden', textOverflow: 'ellipsis' });
  });

  it('gives the full title in a tooltip', async () => {
    const { user } = renderHeader();
    await user.hover(screen.getByText(TITLE));
    expect(await screen.findByRole('tooltip')).toHaveTextContent(TITLE);
  });

  it('aligns the tooltip with the start of the header, where the title is', async () => {
    const { user } = renderHeader();
    await user.hover(screen.getByText(TITLE));
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip.closest('[data-align]')).toHaveAttribute('data-align', 'start');
  });

  it('gives the full title when the pointer is on the menu button, which covers a part of the title', async () => {
    const { user } = renderHeader();
    await user.hover(screen.getByLabelText('View more'));
    expect(await screen.findByRole('tooltip')).toHaveTextContent(TITLE);
  });

  it('takes no width from the title for the menu button while it is hidden', () => {
    renderHeader();
    const menuButton = screen.getByLabelText('View more');
    expect(menuButton).not.toBeVisible();
    expect(menuButton).toHaveStyle({ position: 'absolute' });
  });

  it('keeps the menu button visible next to the title while its menu is open', () => {
    renderHeader(true);
    const menuButton = screen.getByRole('button', { name: 'View more' });
    expect(menuButton).toBeVisible();
    expect(menuButton).not.toHaveStyle({ position: 'absolute' });
  });
});
