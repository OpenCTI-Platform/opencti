import React from 'react';
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { DataTableLinesDummy, DataTableLinesPlaceholder } from './DataTableLine';

describe('DataTableLinesPlaceholder', () => {
  it('renders without the context of the table, as DataTable shows it before building the table', () => {
    render(<DataTableLinesPlaceholder number={3} />);
    expect(screen.getByTestId('datatable-lines-placeholder').children).toHaveLength(3);
  });

  it('is needed: the dummy lines of the table only render inside the table', () => {
    expect(() => render(<DataTableLinesDummy number={1} />)).toThrow('Hook used outside of DataTableProvider');
  });
});
