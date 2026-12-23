import React from 'react';
import { screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import HistoryDrawer, { FORMER_HISTORY_PAGE } from './HistoryDrawer';

const mocks = vi.hoisted(() => ({
  useLazyLoadQuery: vi.fn(),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
  useLazyLoadQuery: mocks.useLazyLoadQuery,
  useFragment: (_fragment: unknown, data: unknown) => data,
}));

const userContext = (flagOn: boolean) => createMockUserContext({
  settings: {
    platform_feature_flags: flagOn ? [{ id: 'CROSS_TYPE_MERGE', enable: true }] : [],
  },
});

const mergeLogResponse = {
  log: {
    id: 'log-1',
    user: { name: 'admin' },
    context_data: {
      entity_type: 'Tool',
      message: 'merges Malware `Mimikatz` in Tool `Mimikatz`',
      changes: [],
      merged_sources: [{ id: 'malware-1', entity_type: 'Malware', entity_name: 'Mimikatz' }],
    },
  },
};

const formerHistoryResponse = {
  logs: {
    pageInfo: { hasNextPage: true },
    edges: [{
      node: {
        id: 'old-log-1',
        event_type: 'mutation',
        event_scope: 'create',
        timestamp: '2026-10-01T10:00:00.000Z',
        user: { name: 'connector' },
        context_data: { message: 'creates Malware `Mimikatz`', commit: null, to_id: null, from_id: null, external_references: [] },
      },
    }],
  },
};

describe('RFC-OCTI-0013/TST-005 HistoryDrawer former history link (AC-022)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('links a cross-type merge log to the absorbed entity\'s former history and opens it', async () => {
    mocks.useLazyLoadQuery.mockImplementation((_query: unknown, variables: Record<string, unknown>) => (
      'id' in variables ? mergeLogResponse : formerHistoryResponse
    ));

    const { user } = testRender(
      <HistoryDrawer open onClose={vi.fn()} title="Knowledge log details" logId="log-1" />,
      { userContext: userContext(true) },
    );

    const linkButton = screen.getByRole('button', { name: 'See the former history of Malware Mimikatz' });
    await user.click(linkButton);

    expect(screen.getByText('Former history of Malware Mimikatz')).toBeInTheDocument();
    expect(screen.getByText(/creates Malware/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('button', { name: 'See the former history of Malware Mimikatz' })).toBeInTheDocument();
  });

  it('loads more of the former history on request', async () => {
    mocks.useLazyLoadQuery.mockImplementation((_query: unknown, variables: Record<string, unknown>) => {
      if ('id' in variables) return mergeLogResponse;
      return { logs: { ...formerHistoryResponse.logs, pageInfo: { hasNextPage: variables.first === FORMER_HISTORY_PAGE } } };
    });
    const { user } = testRender(<HistoryDrawer open onClose={vi.fn()} title="Knowledge log details" logId="log-1" />, { userContext: userContext(true) });
    await user.click(screen.getByRole('button', { name: 'See the former history of Malware Mimikatz' }));

    await user.click(screen.getByRole('button', { name: 'Show more' }));

    expect(mocks.useLazyLoadQuery).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ first: 2 * FORMER_HISTORY_PAGE }));
    expect(screen.queryByRole('button', { name: 'Show more' })).not.toBeInTheDocument();
  });

  it('keeps the link of a merge already done when CROSS_TYPE_MERGE is turned off (AC-051)', () => {
    mocks.useLazyLoadQuery.mockReturnValue(mergeLogResponse);

    testRender(
      <HistoryDrawer open onClose={vi.fn()} title="Knowledge log details" logId="log-1" />,
      { userContext: userContext(false) },
    );

    expect(screen.getByRole('button', { name: 'See the former history of Malware Mimikatz' })).toBeInTheDocument();
  });
});
