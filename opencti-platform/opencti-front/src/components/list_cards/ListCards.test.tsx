import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../utils/tests/test-render';
import ListCards from './ListCards';

vi.mock('../SearchInput', () => ({ default: () => null }));

const dataColumns = { name: { label: 'Name' }, created: { label: 'Original creation date' } };
const userContext = createMockUserContext({ schema: { filterKeysSchema: new Map() } });

interface CardsProps {
  initialOrderAsc?: boolean;
  onSort?: (field: string, orderAsc: boolean) => void;
}

const Cards = ({ initialOrderAsc = true, onSort }: CardsProps) => {
  const [{ sortBy, orderAsc }, setSort] = useState({ sortBy: 'name', orderAsc: initialOrderAsc });
  return (
    <ListCards
      sortBy={sortBy}
      orderAsc={orderAsc}
      dataColumns={dataColumns}
      handleSearch={() => {}}
      handleSort={(field: string, asc: boolean) => {
        onSort?.(field, asc);
        setSort({ sortBy: field, orderAsc: asc });
      }}
    >
      <div />
    </ListCards>
  );
};

const directionButton = () => screen.getByRole('button', { name: 'Sort by' });

describe('ListCards sort indicator', () => {
  it('points up for an ascending sort', () => {
    testRender(<Cards />, { userContext });

    expect(within(directionButton()).getByTestId('ArrowUpwardIcon')).toBeInTheDocument();
    expect(within(directionButton()).queryByTestId('ArrowDownwardIcon')).not.toBeInTheDocument();
  });

  it('points down for a descending sort', () => {
    testRender(<Cards initialOrderAsc={false} />, { userContext });

    expect(within(directionButton()).getByTestId('ArrowDownwardIcon')).toBeInTheDocument();
    expect(within(directionButton()).queryByTestId('ArrowUpwardIcon')).not.toBeInTheDocument();
  });

  it('follows the direction each time it is reversed', async () => {
    const onSort = vi.fn();
    const { user } = testRender(<Cards onSort={onSort} />, { userContext });

    await user.click(directionButton());
    expect(onSort).toHaveBeenLastCalledWith('name', false);
    expect(within(directionButton()).getByTestId('ArrowDownwardIcon')).toBeInTheDocument();

    await user.click(directionButton());
    expect(onSort).toHaveBeenLastCalledWith('name', true);
    expect(within(directionButton()).getByTestId('ArrowUpwardIcon')).toBeInTheDocument();
  });

  it('keeps the direction when the cards are sorted by another field', async () => {
    const onSort = vi.fn();
    const { user } = testRender(<Cards initialOrderAsc={false} onSort={onSort} />, { userContext });

    await user.click(screen.getByRole('combobox', { name: 'Sort by' }));
    await user.click(await screen.findByRole('option', { name: 'Original creation date' }));

    expect(onSort).toHaveBeenCalledExactlyOnceWith('created', false);
    expect(within(directionButton()).getByTestId('ArrowDownwardIcon')).toBeInTheDocument();
  });
});
