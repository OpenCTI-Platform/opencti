import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import StixCyberObservableEntities from './StixCyberObservableEntities';

const { queryVariables } = vi.hoisted(() => ({ queryVariables: vi.fn() }));

vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  QueryRenderer: ({ variables }: { variables: unknown }) => {
    queryVariables(variables);
    return null;
  },
}));
vi.mock('../../common/stix_core_relationships/StixCoreRelationshipCreationFromEntity', () => ({ default: () => null }));
vi.mock('../../../../components/SearchInput', () => ({ default: () => null }));
vi.mock('../../../../utils/Security', () => ({ default: () => null }));

const header = (name: string) => within(screen.getByRole('button', { name }));

describe('StixCyberObservableEntities sort indicator', () => {
  beforeEach(() => {
    queryVariables.mockClear();
  });

  it('points in the direction requested from the API', async () => {
    const { user } = testRender(<StixCyberObservableEntities entityId="observable-id" />);
    expect(screen.queryByTestId(/^ArrowDrop/)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Start time' }));
    expect(queryVariables).toHaveBeenLastCalledWith(expect.objectContaining({ orderBy: 'start_time', orderMode: 'asc' }));
    expect(header('Start time').getByTestId('ArrowDropUpIcon')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Stop time' }));
    expect(queryVariables).toHaveBeenLastCalledWith(expect.objectContaining({ orderBy: 'stop_time', orderMode: 'desc' }));
    expect(header('Stop time').getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
    expect(screen.getAllByTestId(/^ArrowDrop/)).toHaveLength(1);
  });
});
