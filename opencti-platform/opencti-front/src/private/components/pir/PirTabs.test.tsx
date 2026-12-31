import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import PirTabs from './PirTabs';

vi.mock('react-relay', async (importOriginal) => ({
  ...await importOriginal<typeof import('react-relay')>(),
  useFragment: () => ({ id: 'pir-id' }),
}));

describe('Component: PirTabs', () => {
  it('names the tab of the flagged elements "Entities"', () => {
    testRender(<PirTabs data={{} as never} />);

    expect(screen.getByRole('tab', { name: 'Entities' })).toHaveAttribute('href', '/dashboard/pirs/pir-id/threats');
    expect(screen.queryByRole('tab', { name: 'Threats' })).not.toBeInTheDocument();
  });
});
