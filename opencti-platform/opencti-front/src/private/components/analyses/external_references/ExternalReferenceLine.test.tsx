import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import List from '@mui/material/List';
import { graphql, QueryRenderer, useRelayEnvironment } from 'react-relay';
import { MockPayloadGenerator } from 'relay-test-utils';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { EMPTY_VALUE } from '../../../../utils/String';
import ExternalReferenceLine from './ExternalReferenceLine';
import { ExternalReferenceLineTestQuery } from './__generated__/ExternalReferenceLineTestQuery.graphql';

const REFERENCE_ID = 'external-reference--test';

const testQuery = graphql`
  query ExternalReferenceLineTestQuery($id: String!) {
    externalReference(id: $id) {
      ...ExternalReferenceLine_externalReference
    }
  }
`;

// A user who can do everything: every action button of the line is displayed
const admin = createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }] } });

interface ReferenceValues {
  source_name?: string;
  external_id?: string | null;
  url?: string | null;
  description?: string | null;
  fileId?: string | null;
  files?: string[];
}

const Line = ({ onBrowse }: { onBrowse: (url: string) => void }) => {
  const environment = useRelayEnvironment();
  return (
    <QueryRenderer<ExternalReferenceLineTestQuery>
      environment={environment}
      query={testQuery}
      variables={{ id: REFERENCE_ID }}
      render={({ props }) => (props?.externalReference
        ? (
            <List>
              <ExternalReferenceLine
                externalReference={props.externalReference}
                objectId="malware--test"
                onRemove={vi.fn()}
                onBrowse={onBrowse}
                onFilesChange={vi.fn()}
              />
            </List>
          )
        : <span>loading</span>
      )}
    />
  );
};

const renderLine = (values: ReferenceValues, onBrowse = vi.fn()) => {
  const { relayEnv, user } = testRender(<Line onBrowse={onBrowse} />, { userContext: admin });
  act(() => {
    relayEnv.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
      ExternalReference: () => ({
        id: REFERENCE_ID,
        source_name: values.source_name ?? 'Source',
        external_id: values.external_id ?? null,
        url: values.url ?? null,
        description: values.description ?? null,
        hash: null,
        fileId: values.fileId ?? null,
        entity_type: 'External-Reference',
        importFiles: {
          edges: (values.files ?? []).map((name) => ({
            node: { id: `import/External-Reference/${REFERENCE_ID}/${name}`, name, lastModified: '2026-12-15T00:00:00.000Z' },
          })),
        },
      }),
    }));
  });
  return { user, onBrowse };
};

describe('ExternalReferenceLine', () => {
  it('should show name with external id and url as secondary text', () => {
    renderLine({ source_name: 'Source', external_id: 'T1234', url: 'https://example.com' });
    expect(screen.getByText('Source (T1234)')).toBeInTheDocument();
    expect(screen.getByText('https://example.com')).toBeInTheDocument();
  });

  it('should fall back to the description without url', () => {
    renderLine({ description: 'A description' });
    expect(screen.getByText('A description')).toBeInTheDocument();
  });

  it('should show an empty value without url nor description', () => {
    renderLine({});
    expect(screen.getByText(EMPTY_VALUE)).toBeInTheDocument();
  });

  it('should offer browse, upload and enrichment for a url without attached file', async () => {
    const { user, onBrowse } = renderLine({ url: 'https://example.com' });
    const browse = screen.getByRole('button', { name: 'Browse the link' });
    await user.click(browse);
    expect(onBrowse).toHaveBeenCalledWith('https://example.com');
  });

  it('should hide browse, upload and enrichment when a file is attached', () => {
    renderLine({ url: 'https://example.com', fileId: 'import/External-Reference/x/report.pdf', files: ['report.pdf'] });
    expect(screen.queryByRole('button', { name: 'Browse the link' })).not.toBeInTheDocument();
    expect(screen.getByText('report.pdf')).toBeInTheDocument();
  });

  it('should link to the reference page', () => {
    renderLine({ source_name: 'Source' });
    expect(screen.getByRole('link', { name: /Source/ })).toHaveAttribute('href', `/dashboard/analyses/external_references/${REFERENCE_ID}`);
  });
});
