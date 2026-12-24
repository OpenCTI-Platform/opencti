import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../utils/tests/test-render';
import ViewAllButton from './ViewAllButton';

describe('ViewAllButton', () => {
  it('should link to the page listing every item, with the total', () => {
    testRender(<ViewAllButton to="/dashboard/threats/intrusion_sets/1/analyses" totalCount={42} />);

    expect(screen.getByRole('link', { name: 'View all (42)' })).toHaveAttribute('href', '/dashboard/threats/intrusion_sets/1/analyses');
  });

  it('should render nothing when there is no item', () => {
    testRender(<ViewAllButton to="/somewhere" totalCount={0} />);

    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });
});
