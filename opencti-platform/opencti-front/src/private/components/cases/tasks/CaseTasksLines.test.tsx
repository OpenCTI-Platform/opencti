import { ComponentProps, Suspense } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import { MockPayloadGenerator } from 'relay-test-utils';
import testRender from '../../../../utils/tests/test-render';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CaseTasksLines, { caseTasksLinesQuery } from './CaseTasksLines';
import { CaseTasksLinesQuery } from './__generated__/CaseTasksLinesQuery.graphql';

vi.mock('./CaseTasksLine', () => ({
  CaseTasksLine: () => <li data-testid="task-line" />,
}));

// Every query variable is listed so the mock network can match the pending request.
const paginationOptions = {
  count: 25,
  filters: null,
  cursor: null,
  orderBy: 'name' as const,
  orderMode: 'asc' as const,
};

const Tasks = () => {
  const queryRef = useQueryLoading<CaseTasksLinesQuery>(caseTasksLinesQuery, paginationOptions);
  const props = {
    caseId: 'case-id',
    queryRef,
    paginationOptions,
    enableReferences: false,
  } as unknown as ComponentProps<typeof CaseTasksLines>;
  return queryRef ? <Suspense><CaseTasksLines {...props} /></Suspense> : null;
};

const renderTasks = () => {
  const { relayEnv, user } = testRender(<Tasks />);
  const resolvePage = async (from: number, size: number, hasNextPage: boolean) => {
    await act(async () => {
      relayEnv.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
        TaskConnection: () => ({
          edges: Array.from({ length: size }, (_, i) => ({
            cursor: `cursor-${from + i}`,
            node: { id: `task-${from + i}`, __typename: 'Task' },
          })),
          pageInfo: { endCursor: `cursor-${from + size - 1}`, hasNextPage },
        }),
      }));
    });
  };
  const pendingRequests = () => relayEnv.mock.getAllOperations().length;
  return { relayEnv, user, resolvePage, pendingRequests };
};

describe('CaseTasksLines', () => {
  it('should load every page and stop when there is no next one', async () => {
    const { resolvePage, pendingRequests } = renderTasks();

    await resolvePage(0, 25, true);
    await resolvePage(25, 100, true);
    await resolvePage(125, 5, false);

    expect(screen.getAllByTestId('task-line')).toHaveLength(130);
    expect(pendingRequests()).toEqual(0);
  });

  it('should offer a retry instead of looping when a page fails', async () => {
    const { relayEnv, user, resolvePage, pendingRequests } = renderTasks();
    await resolvePage(0, 25, true);

    await act(async () => {
      relayEnv.mock.rejectMostRecentOperation(new Error('network'));
    });

    expect(pendingRequests()).toEqual(0);
    expect(screen.getByRole('alert')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await resolvePage(25, 5, false);

    expect(screen.getAllByTestId('task-line')).toHaveLength(30);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
