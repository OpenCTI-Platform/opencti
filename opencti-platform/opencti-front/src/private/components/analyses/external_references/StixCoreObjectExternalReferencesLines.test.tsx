import React from 'react';
import { describe, expect, it } from 'vitest';
import { act, screen } from '@testing-library/react';
import { QueryRenderer, useRelayEnvironment } from 'react-relay';
import { MockPayloadGenerator } from 'relay-test-utils';
import { OperationDescriptor } from 'relay-runtime';
import testRender from '../../../../utils/tests/test-render';
import StixCoreObjectExternalReferencesLines, { stixCoreObjectExternalReferencesLinesQuery } from './StixCoreObjectExternalReferencesLines';
import { EXTERNAL_REFERENCES_FIRST_BATCH } from './externalReferencesShowMore';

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

// The panel as the overview renders it, on the mock environment of the test
const Panel = () => {
  const environment = useRelayEnvironment();
  return (
    <QueryRenderer
      environment={environment}
      query={stixCoreObjectExternalReferencesLinesQuery}
      variables={{ id: ENTITY_ID, count: EXTERNAL_REFERENCES_FIRST_BATCH }}
      render={({ props }) => (props
        ? <StixCoreObjectExternalReferencesLines stixCoreObjectId={ENTITY_ID} data={props as never} />
        : <span>loading</span>
      )}
    />
  );
};

describe('StixCoreObjectExternalReferencesLines', () => {
  it('should display the first 7 references and the number of the others', async () => {
    const { relayEnv } = testRender(<Panel />);
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => resolvePage(operation, 0, EXTERNAL_REFERENCES_FIRST_BATCH)));

    expect(await screen.findByText('Source 0')).toBeInTheDocument();
    expect(screen.getByText('Source 6')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (13)' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('should load the next 10 references after the last one loaded', async () => {
    const { relayEnv, user } = testRender(<Panel />);
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => resolvePage(operation, 0, EXTERNAL_REFERENCES_FIRST_BATCH)));

    await user.click(await screen.findByRole('button', { name: 'Show more (13)' }));
    const operation = relayEnv.mock.getMostRecentOperation();
    expect(operation.request.variables).toEqual({ count: 10, cursor: 'cursor-6', id: ENTITY_ID });
    act(() => relayEnv.mock.resolve(operation, resolvePage(operation, 7, 10)));

    expect(await screen.findByText('Source 16')).toBeInTheDocument();
    expect(screen.getByText('Source 0')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should fold back to the first 7 once everything is loaded, and display them again without refetching', async () => {
    const { relayEnv, user } = testRender(<Panel />);
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => resolvePage(operation, 0, EXTERNAL_REFERENCES_FIRST_BATCH)));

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
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
    expect(screen.getByText('Source 16')).toBeInTheDocument();
    expect(screen.queryByText('Source 17')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should not offer to show more when every reference fits in the first batch', async () => {
    const { relayEnv } = testRender(<Panel />);
    act(() => relayEnv.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
      StixCoreObject: () => ({ __typename: 'Malware', id: ENTITY_ID }),
      ExternalReferenceConnection: () => ({
        edges: references(0, 3),
        pageInfo: { globalCount: 3, hasNextPage: false, endCursor: 'cursor-2' },
      }),
    })));

    expect(await screen.findByText('Source 2')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Show more/ })).not.toBeInTheDocument();
  });
});
