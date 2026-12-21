import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import { MockPayloadGenerator } from 'relay-test-utils';
import { OperationDescriptor } from 'relay-runtime';
import { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import StixCoreRelationshipExternalReferences from './StixCoreRelationshipExternalReferences';
import { SHOW_MORE_BATCHES } from '../../../../utils/hooks/useShowMore';

// The search input needs the chatbot context of the application: a plain field stands for it
vi.mock('../../../../components/SearchInput', () => ({
  default: ({ onSubmit, keyword }: { onSubmit: (value: string) => void; keyword?: string }) => (
    <input
      aria-label="Search"
      defaultValue={keyword}
      onKeyDown={(event) => {
        if (event.key === 'Enter') onSubmit(event.currentTarget.value);
      }}
    />
  ),
}));

const RELATIONSHIP_ID = 'relationship--test';
const TOTAL = 20;

// A user who can edit the knowledge: the menu of each line is displayed
const admin = createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }] } });

// References without url nor file: the simplest line, without browse or enrichment buttons
const references = (from: number, count: number) => Array.from({ length: count }, (_, index) => {
  const position = from + index;
  return {
    cursor: `cursor-${position}`,
    node: {
      id: `external-reference--${position}`,
      source_name: `Source ${position}`,
      external_id: null,
      description: `Description ${position}`,
      url: null,
      hash: null,
      entity_type: 'External-Reference',
      fileId: null,
      importFiles: { edges: [] },
    },
  };
});

// A page of the references of the relationship, from the given position
const resolvePage = (operation: OperationDescriptor, from: number, count: number) => MockPayloadGenerator.generate(operation, {
  StixCoreRelationship: () => ({ id: RELATIONSHIP_ID }),
  ExternalReferenceConnection: () => ({
    edges: references(from, count),
    pageInfo: {
      globalCount: TOTAL,
      hasNextPage: from + count < TOTAL,
      endCursor: `cursor-${from + count - 1}`,
    },
  }),
});

// The first page is loaded with the variables the panel gives, not the ones Relay completes (cursor: null):
// the mock environment only answers a request whose variables match exactly
const resolveFirstPage = (
  relayEnv: RelayMockEnvironment,
  payload: (operation: OperationDescriptor) => ReturnType<typeof MockPayloadGenerator.generate> = (operation) => resolvePage(operation, 0, SHOW_MORE_BATCHES.first),
) => {
  const operation = relayEnv.mock.getMostRecentOperation();
  const sent = { ...operation, request: { ...operation.request, variables: { id: RELATIONSHIP_ID, count: SHOW_MORE_BATCHES.first } } };
  act(() => relayEnv.mock.resolve(sent, payload(operation)));
};

// The panel as the relationship overview renders it
const Panel = () => <StixCoreRelationshipExternalReferences stixCoreRelationshipId={RELATIONSHIP_ID} />;

describe('StixCoreRelationshipExternalReferencesLines', () => {
  it('should display the first 7 references and the number of the others', async () => {
    const { relayEnv } = testRender(<Panel />);
    resolveFirstPage(relayEnv);

    expect(await screen.findByText('Source 0')).toBeInTheDocument();
    expect(screen.getByText('Source 6')).toBeInTheDocument();
    expect(screen.queryByText('Source 7')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (13)' })).toBeInTheDocument();
  });

  it('should load the next 10 references after the last one loaded', async () => {
    const { relayEnv, user } = testRender(<Panel />);
    resolveFirstPage(relayEnv);

    await user.click(await screen.findByRole('button', { name: 'Show more (13)' }));
    const operation = relayEnv.mock.getMostRecentOperation();
    expect(operation.request.node.operation.name).toBe('StixCoreRelationshipExternalReferencesLinesPaginationQuery');
    expect(operation.request.variables).toEqual({ count: 10, cursor: 'cursor-6', search: null, id: RELATIONSHIP_ID });
    act(() => relayEnv.mock.resolve(operation, resolvePage(operation, 7, 10)));

    expect(await screen.findByText('Source 16')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should remove a reference from the list once the removal is confirmed', async () => {
    const { relayEnv, user } = testRender(<Panel />, { userContext: admin });
    resolveFirstPage(relayEnv);
    expect(await screen.findByText('Source 0')).toBeInTheDocument();

    await user.click(screen.getAllByRole('button', { name: 'Open menu' })[0]);
    await user.click(await screen.findByText('Remove from this object'));
    await user.click(await screen.findByRole('button', { name: 'Confirm' }));

    const operation = relayEnv.mock.getMostRecentOperation();
    expect(operation.request.node.operation.name).toBe('AddExternalReferencesRelationDeleteMutation');
    expect(operation.request.variables).toEqual({
      id: 'external-reference--0',
      fromId: RELATIONSHIP_ID,
      relationship_type: 'external-reference',
    });
    act(() => relayEnv.mock.resolve(operation, MockPayloadGenerator.generate(operation)));

    await waitFor(() => expect(screen.queryByText('Source 0')).not.toBeInTheDocument());
    expect(screen.getByText('Source 1')).toBeInTheDocument();
  });
});
