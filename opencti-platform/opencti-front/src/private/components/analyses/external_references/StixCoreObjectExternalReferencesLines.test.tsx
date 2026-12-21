import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import { MockPayloadGenerator } from 'relay-test-utils';
import { OperationDescriptor } from 'relay-runtime';
import { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import testRender from '../../../../utils/tests/test-render';
import StixCoreObjectExternalReferences from './StixCoreObjectExternalReferences';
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

const ENTITY_ID = 'malware--test';
const TOTAL = 20;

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

// A page of the references of the entity, from the given position
const resolvePage = (operation: OperationDescriptor, from: number, count: number) => MockPayloadGenerator.generate(operation, {
  StixCoreObject: () => ({ __typename: 'Malware', id: ENTITY_ID }),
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
  const sent = { ...operation, request: { ...operation.request, variables: { id: ENTITY_ID, count: SHOW_MORE_BATCHES.first } } };
  act(() => relayEnv.mock.resolve(sent, payload(operation)));
};

// The panel as the overview renders it, on the mock environment of the test
const Panel = () => <StixCoreObjectExternalReferences stixCoreObjectId={ENTITY_ID} />;

describe('StixCoreObjectExternalReferencesLines', () => {
  it('should display the first 7 references and the number of the others', async () => {
    const { relayEnv } = testRender(<Panel />);
    resolveFirstPage(relayEnv);

    expect(await screen.findByText('Source 0')).toBeInTheDocument();
    expect(screen.getByText('Source 6')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (13)' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('should load the next 10 references after the last one loaded', async () => {
    const { relayEnv, user } = testRender(<Panel />);
    resolveFirstPage(relayEnv);

    await user.click(await screen.findByRole('button', { name: 'Show more (13)' }));
    const operation = relayEnv.mock.getMostRecentOperation();
    expect(operation.request.node.operation.name).toBe('StixCoreObjectExternalReferencesLinesPaginationQuery');
    expect(operation.request.variables).toEqual({ count: 10, cursor: 'cursor-6', search: null, id: ENTITY_ID });
    act(() => relayEnv.mock.resolve(operation, resolvePage(operation, 7, 10)));

    expect(await screen.findByText('Source 16')).toBeInTheDocument();
    expect(screen.getByText('Source 0')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should fold back to the first 7 once everything is loaded, and display them again without refetching', async () => {
    const { relayEnv, user } = testRender(<Panel />);
    resolveFirstPage(relayEnv);

    await user.click(await screen.findByRole('button', { name: 'Show more (13)' }));
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => resolvePage(operation, 7, 10)));
    await user.click(await screen.findByRole('button', { name: 'Show more (3)' }));
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => resolvePage(operation, 17, 3)));

    // Everything is displayed
    expect(await screen.findByText('Source 19')).toBeInTheDocument();
    const showLess = screen.getByRole('button', { name: 'Show less' });
    expect(showLess).toHaveAttribute('aria-expanded', 'true');

    await user.click(showLess);
    expect(screen.queryByText('Source 7')).not.toBeInTheDocument();
    expect(screen.getByText('Source 6')).toBeInTheDocument();

    // The references already loaded come back without a new request
    await user.click(screen.getByRole('button', { name: 'Show more (13)' }));
    // (the first page stays listed: resolveFirstPage answered its request, not its operation)
    const operationNames = relayEnv.mock.getAllOperations().map((operation) => operation.request.node.operation.name);
    expect(operationNames).not.toContain('StixCoreObjectExternalReferencesLinesPaginationQuery');
    expect(screen.getByText('Source 16')).toBeInTheDocument();
    expect(screen.queryByText('Source 17')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should not offer to show more when every reference fits in the first batch', async () => {
    const { relayEnv } = testRender(<Panel />);
    resolveFirstPage(relayEnv, (operation) => MockPayloadGenerator.generate(operation, {
      StixCoreObject: () => ({ __typename: 'Malware', id: ENTITY_ID }),
      ExternalReferenceConnection: () => ({
        edges: references(0, 3),
        pageInfo: { globalCount: 3, hasNextPage: false, endCursor: 'cursor-2' },
      }),
    }));

    expect(await screen.findByText('Source 2')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Show more/ })).not.toBeInTheDocument();
  });
});
