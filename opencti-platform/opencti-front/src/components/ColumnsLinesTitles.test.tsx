import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender from '../utils/tests/test-render';
import ColumnsLinesTitles from './ColumnsLinesTitles';

const dataColumns = {
  name: { label: 'Name', width: '40%', isSortable: true },
  created_at: { label: 'Platform creation date', width: '40%', isSortable: true },
  groups: { label: 'Groups', width: '20%', isSortable: false },
};

interface TitlesProps {
  initialOrderAsc?: boolean;
  onSort?: (field: string, orderAsc: boolean) => void;
}

const Titles = ({ initialOrderAsc = true, onSort }: TitlesProps) => {
  const [{ sortBy, orderAsc }, setSort] = useState({ sortBy: 'name', orderAsc: initialOrderAsc });
  return (
    <ColumnsLinesTitles
      sortBy={sortBy}
      orderAsc={orderAsc}
      dataColumns={dataColumns}
      handleSort={(field, asc) => {
        onSort?.(field, asc);
        setSort({ sortBy: field, orderAsc: asc });
      }}
    />
  );
};

const header = (name: string) => within(screen.getByRole('button', { name }));

describe('ColumnsLinesTitles sort indicator', () => {
  it('points up for an ascending sort', () => {
    testRender(<Titles />);

    expect(header('Name').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();
    expect(header('Name').queryByTestId('ArrowDropDownIcon')).not.toBeInTheDocument();
  });

  it('points down for a descending sort', () => {
    testRender(<Titles initialOrderAsc={false} />);

    expect(header('Name').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
    expect(header('Name').queryByTestId('ArrowDropUpIcon')).not.toBeInTheDocument();
  });

  it('follows the direction each time it is reversed', async () => {
    const onSort = vi.fn();
    const { user } = testRender(<Titles onSort={onSort} />);

    await user.click(screen.getByRole('button', { name: 'Name' }));
    expect(onSort).toHaveBeenLastCalledWith('name', false);
    expect(header('Name').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Name' }));
    expect(onSort).toHaveBeenLastCalledWith('name', true);
    expect(header('Name').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();
  });

  it('only marks the sorted column, and moves to the next one sorted', async () => {
    const { user } = testRender(<Titles initialOrderAsc={false} />);
    expect(screen.getAllByTestId(/^ArrowDrop/)).toHaveLength(1);

    await user.click(screen.getByRole('button', { name: 'Platform creation date' }));

    expect(screen.getAllByTestId(/^ArrowDrop/)).toHaveLength(1);
    expect(header('Platform creation date').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();
  });

  it('marks no column when the lines are not sorted', () => {
    testRender(<ColumnsLinesTitles dataColumns={dataColumns} />);

    expect(screen.getByRole('button', { name: 'Name' })).toBeInTheDocument();
    expect(screen.queryByTestId(/^ArrowDrop/)).not.toBeInTheDocument();
  });

  it('gives no sort control to a column that is not sortable', () => {
    testRender(<Titles />);

    expect(screen.getByText('Groups')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Groups' })).not.toBeInTheDocument();
  });
});
