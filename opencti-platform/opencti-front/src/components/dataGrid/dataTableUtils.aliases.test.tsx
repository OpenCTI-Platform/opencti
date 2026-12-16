import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../utils/tests/test-render';
import { defaultColumnsMap } from './dataTableUtils';

describe('The aliases column', () => {
  const renderAliases = (aliases: string[] | null) => testRender(<>{defaultColumnsMap.get('aliases')?.render?.({ aliases } as never, {} as never)}</>);

  it('shows the aliases as the labels are shown', () => {
    renderAliases(['Alias1', 'A1', 'A2']);
    ['Alias1', 'A1', 'A2'].forEach((alias) => expect(screen.getAllByText(alias).length).toBeGreaterThan(0));
  });

  it('shows no value when there is no alias', () => {
    renderAliases(null);
    expect(screen.getByText('-')).toBeInTheDocument();
  });
});
