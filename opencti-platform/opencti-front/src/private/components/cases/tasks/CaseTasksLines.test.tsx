import { ComponentProps } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import CaseTasksLines from './CaseTasksLines';

const pagination = vi.hoisted(() => ({
  total: 0,
  hasNext: false,
  isLoading: false,
  loadMore: vi.fn(),
}));

vi.mock('../../../../utils/hooks/usePreloadedPaginationFragment', () => ({
  default: () => ({
    data: {
      tasks: {
        edges: Array.from({ length: pagination.total }, (_, i) => ({ node: { id: `task-${i}` } })),
      },
    },
    hasMore: () => pagination.hasNext,
    isLoading: pagination.isLoading,
    loadMore: pagination.loadMore,
  }),
}));

vi.mock('./CaseTasksLine', () => ({
  CaseTasksLine: () => <li data-testid="task-line" />,
}));

const renderTasks = () => {
  const props = {
    caseId: 'case-id',
    paginationOptions: { count: 25 },
    enableReferences: false,
  } as unknown as ComponentProps<typeof CaseTasksLines>;
  return testRender(<CaseTasksLines {...props} />);
};

describe('CaseTasksLines', () => {
  beforeEach(() => {
    pagination.loadMore.mockClear();
    pagination.isLoading = false;
  });

  it('should request the next page while some tasks are not loaded', () => {
    pagination.total = 25;
    pagination.hasNext = true;
    renderTasks();
    expect(pagination.loadMore).toHaveBeenCalledExactlyOnceWith(100);
  });

  it('should display every loaded task and stop when there is no next page', () => {
    pagination.total = 60;
    pagination.hasNext = false;
    renderTasks();
    expect(screen.getAllByTestId('task-line')).toHaveLength(60);
    expect(pagination.loadMore).not.toHaveBeenCalled();
  });
});
