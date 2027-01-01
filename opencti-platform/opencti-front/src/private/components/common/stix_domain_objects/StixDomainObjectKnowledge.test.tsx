import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import StixDomainObjectKnowledge from './StixDomainObjectKnowledge';

// Each number card gets its total from a query: answer all of them at once.
vi.mock('../../../../relay/environment', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../relay/environment')>();
  return {
    ...actual,
    QueryRenderer: ({ render }: { render: (data: unknown) => React.ReactNode }) => render({
      props: {
        reportsNumber: { total: 1234, count: 1000 },
        stixCoreRelationshipsNumber: { total: 1234567, count: 1234000 },
      },
    }),
  };
});
vi.mock('../../analyses/reports/StixCoreObjectReportsHorizontalBar', () => ({ default: () => null }));
vi.mock('../stix_core_relationships/EntityStixCoreRelationshipsHorizontalBars', () => ({ default: () => null }));
vi.mock('../../events/stix_sighting_relationships/EntityStixSightingRelationshipsDonut', () => ({ default: () => null }));

describe('StixDomainObjectKnowledge', () => {
  it('shows totals of 1,000 and more once formatted, not NaN', () => {
    testRender(<StixDomainObjectKnowledge stixDomainObjectId="system-id" stixDomainObjectType="System" />);

    expect(screen.getByTestId('card-number-Total reports').textContent).toBe('1.23K');
    expect(screen.getByTestId('card-number-Total observables').textContent).toBe('1.23M');
    expect(screen.getByTestId('card-number-Total relations').textContent).toBe('1.23M');
    expect(screen.queryByText('NaN')).toBeNull();
  });
});
