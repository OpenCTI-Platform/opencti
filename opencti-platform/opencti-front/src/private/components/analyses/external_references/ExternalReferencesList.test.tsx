import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import { graphql, QueryRenderer, useRelayEnvironment } from 'react-relay';
import { MockPayloadGenerator } from 'relay-test-utils';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { NO_DATA_WIDGET_MESSAGE } from '../../../../components/dashboard/WidgetNoData';
import ExternalReferencesList from './ExternalReferencesList';
import { ExternalReferencesPagination } from './useExternalReferencesShowMore';
import { ExternalReferencesListTestQuery } from './__generated__/ExternalReferencesListTestQuery.graphql';

const ENTITY_ID = 'malware--test';

const testQuery = graphql`
  query ExternalReferencesListTestQuery($id: String!) {
    stixCoreObject(id: $id) {
      id
      externalReferences(first: 20) {
        pageInfo {
          globalCount
        }
        edges {
          node {
            id
            ...ExternalReferenceLine_externalReference
          }
        }
      }
    }
  }
`;

const admin = createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }] } });

// Everything the test displays is already loaded: the pagination is never asked
const fakePagination: ExternalReferencesPagination = {
  hasNext: false,
  isLoadingNext: false,
  loadNext: vi.fn(),
  refetch: vi.fn(),
};

const Panel = () => {
  const environment = useRelayEnvironment();
  return (
    <QueryRenderer<ExternalReferencesListTestQuery>
      environment={environment}
      query={testQuery}
      variables={{ id: ENTITY_ID }}
      render={({ props }) => (props?.stixCoreObject
        ? (
            <ExternalReferencesList
              objectId={ENTITY_ID}
              edges={props.stixCoreObject.externalReferences?.edges ?? []}
              globalCount={props.stixCoreObject.externalReferences?.pageInfo.globalCount}
              pagination={fakePagination}
            />
          )
        : <span>loading</span>
      )}
    />
  );
};

const renderPanel = (count: number, url: string | null = null) => {
  const { relayEnv, user } = testRender(<Panel />, { userContext: admin });
  act(() => {
    relayEnv.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
      StixCoreObject: () => ({ __typename: 'Malware', id: ENTITY_ID }),
      ExternalReferenceConnection: () => ({
        pageInfo: { globalCount: count },
        edges: Array.from({ length: count }, (_, position) => ({
          node: {
            id: `external-reference--${position}`,
            source_name: `Source ${position}`,
            external_id: null,
            description: null,
            url,
            hash: null,
            fileId: null,
            entity_type: 'External-Reference',
            importFiles: { edges: [] },
          },
        })),
      }),
    }));
  });
  return { user };
};

describe('ExternalReferencesList', () => {
  it('should show the no data message and no Show more when there is no reference', () => {
    renderPanel(0);
    expect(screen.getByText(NO_DATA_WIDGET_MESSAGE)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Show more/ })).not.toBeInTheDocument();
  });

  it('should show 7 lines and "Show more (13)" for 20 references', () => {
    renderPanel(20);
    expect(screen.getByText('Source 6')).toBeInTheDocument();
    expect(screen.queryByText('Source 7')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show more (13)' })).toBeInTheDocument();
  });

  it('should ask to confirm before browsing a link', async () => {
    const open = vi.spyOn(window, 'open').mockImplementation(() => null);
    const { user } = renderPanel(1, 'https://example.com');
    await user.click(screen.getByRole('button', { name: 'Browse the link' }));
    expect(screen.getByText('Do you want to browse this external link?')).toBeInTheDocument();
    expect(screen.getAllByText('https://example.com').length).toBeGreaterThan(1);
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    // The dialog leaves the page once its closing transition is over
    await waitFor(() => expect(screen.queryByText('Do you want to browse this external link?')).not.toBeInTheDocument());
    expect(open).not.toHaveBeenCalled();
    open.mockRestore();
  });
});
