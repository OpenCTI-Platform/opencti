import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender from '../../utils/tests/test-render';
import ListLines from './ListLines';

const ROLES = [
  { name: 'Analyst', created_at: '2026-02-01' },
  { name: 'Connector', created_at: '2026-03-01' },
  { name: 'Administrator', created_at: '2026-01-01' },
];

const dataColumns = {
  name: { label: 'Name', width: '40%', isSortable: true },
  created_at: { label: 'Platform creation date', width: '40%', isSortable: true },
  groups: { label: 'Groups', width: '20%', isSortable: false },
};

type SortField = 'name' | 'created_at';

interface RolesListProps {
  initialSortBy?: SortField;
  initialOrderAsc?: boolean;
  onSort?: (field: string, orderAsc: boolean) => void;
}

// Sorts its rows the way the pages using ListLines do: ascending when orderAsc is true.
const RolesList = ({ initialSortBy = 'name', initialOrderAsc = true, onSort }: RolesListProps) => {
  const [{ sortBy, orderAsc }, setSort] = useState({ sortBy: initialSortBy, orderAsc: initialOrderAsc });
  const roles = [...ROLES].sort((a, b) => a[sortBy].localeCompare(b[sortBy]) * (orderAsc ? 1 : -1));
  return (
    <ListLines
      sortBy={sortBy}
      orderAsc={orderAsc}
      dataColumns={dataColumns}
      handleSort={(field: SortField, asc: boolean) => {
        onSort?.(field, asc);
        setSort({ sortBy: field, orderAsc: asc });
      }}
    >
      <>{roles.map(({ name }) => <li key={name} data-testid="role">{name}</li>)}</>
    </ListLines>
  );
};

const header = (name: string) => within(screen.getByRole('button', { name }));
const roleNames = () => screen.getAllByTestId('role').map((role) => role.textContent);

describe('ListLines sort indicator', () => {
  it('points up when the lines are in ascending order', () => {
    testRender(<RolesList initialSortBy="created_at" />);

    expect(roleNames()).toEqual(['Administrator', 'Analyst', 'Connector']);
    expect(header('Platform creation date').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();
    expect(header('Platform creation date').queryByTestId('ArrowDropDownIcon')).not.toBeInTheDocument();
  });

  it('points down when the lines are in descending order', () => {
    testRender(<RolesList initialSortBy="created_at" initialOrderAsc={false} />);

    expect(roleNames()).toEqual(['Connector', 'Analyst', 'Administrator']);
    expect(header('Platform creation date').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
    expect(header('Platform creation date').queryByTestId('ArrowDropUpIcon')).not.toBeInTheDocument();
  });

  it('follows the order of the lines each time the direction is reversed', async () => {
    const onSort = vi.fn();
    const { user } = testRender(<RolesList onSort={onSort} />);

    await user.click(screen.getByRole('button', { name: 'Name' }));
    expect(onSort).toHaveBeenLastCalledWith('name', false);
    expect(roleNames()).toEqual(['Connector', 'Analyst', 'Administrator']);
    expect(header('Name').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();

    await user.keyboard('{Enter}');
    expect(onSort).toHaveBeenLastCalledWith('name', true);
    expect(roleNames()).toEqual(['Administrator', 'Analyst', 'Connector']);
    expect(header('Name').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();
    expect(onSort).toHaveBeenCalledTimes(2);
  });

  it('only marks the sorted column, and moves to the next one sorted', async () => {
    const onSort = vi.fn();
    const { user } = testRender(<RolesList onSort={onSort} />);
    expect(screen.getAllByTestId(/^ArrowDrop/)).toHaveLength(1);
    expect(header('Name').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Platform creation date' }));

    expect(onSort).toHaveBeenLastCalledWith('created_at', false);
    expect(screen.getAllByTestId(/^ArrowDrop/)).toHaveLength(1);
    expect(header('Platform creation date').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
  });

  it('marks no column when the lines are not sorted', () => {
    testRender(<ListLines dataColumns={dataColumns} />);

    expect(screen.getByRole('button', { name: 'Name' })).toBeInTheDocument();
    expect(screen.queryByTestId(/^ArrowDrop/)).not.toBeInTheDocument();
  });

  it('gives no sort control to a column that is not sortable', () => {
    testRender(<RolesList />);

    expect(screen.getByText('Groups')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Groups' })).not.toBeInTheDocument();
  });
});
