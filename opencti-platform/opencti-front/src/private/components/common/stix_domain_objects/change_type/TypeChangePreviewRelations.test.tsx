import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import TypeChangePreviewRelations, { RELATIONS_PER_GROUP } from './TypeChangePreviewRelations';

const mocks = vi.hoisted(() => ({
  readRelations: vi.fn(),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
}));

vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (_query: unknown, variables: Record<string, unknown>) => ({ toPromise: () => mocks.readRelations(variables) }),
}));

// One group of 60 relations, of which the first `first` are returned
const relationGroups = ({ first }: { first: number }) => ({
  stixDomainObjectChangeTypePreview: {
    relationGroups: [{
      action: 'changed',
      relationshipType: 'exploits',
      newRelationshipType: 'targets',
      otherType: 'Vulnerability',
      side: 'from',
      count: 60,
      combined: 0,
      relations: {
        pageInfo: { globalCount: 60 },
        edges: Array.from({ length: Math.min(first, 60) }, (_, i) => ({
          node: { id: `rel-${i}`, from: { id: 'malware-1', representative: { main: 'Emotet' } }, to: { id: `vuln-${i}`, representative: { main: `CVE-${i}` } } },
        })),
      },
    }],
  },
});

const openRelations = async () => {
  const rendered = testRender(<TypeChangePreviewRelations entityId="malware-1" newType="Tool" />);
  await rendered.user.click(screen.getByRole('button', { name: 'View all relations' }));
  return rendered;
};

describe('RFC-OCTI-0013/TST-005 TypeChangePreviewRelations', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.readRelations.mockImplementation(async (variables: { first: number }) => relationGroups(variables));
  });

  it('offers a retry when the relations fail to load', async () => {
    mocks.readRelations.mockRejectedValueOnce(new Error('Network error'));
    const { user } = await openRelations();

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('CVE-0')).toBeInTheDocument();
  });

  it('shows the next page of relations on request', async () => {
    const { user } = await openRelations();
    expect(await screen.findByText('CVE-49')).toBeInTheDocument();
    expect(screen.queryByText('CVE-50')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Show more' }));

    expect(await screen.findByText('CVE-59')).toBeInTheDocument();
    expect(mocks.readRelations).toHaveBeenLastCalledWith(expect.objectContaining({ first: 2 * RELATIONS_PER_GROUP }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Show more' })).not.toBeInTheDocument());
  });

  it('keeps loaded relations visible and retries the next page when Show more fails', async () => {
    const { user } = await openRelations();
    expect(await screen.findByText('CVE-49')).toBeInTheDocument();

    mocks.readRelations.mockRejectedValueOnce(new Error('Network error'));
    await user.click(screen.getByRole('button', { name: 'Show more' }));

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByText('CVE-49')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('CVE-59')).toBeInTheDocument();
  });

  it('resets loaded relations when the target type changes', async () => {
    const { rerender } = await openRelations();
    expect(await screen.findByText('CVE-0')).toBeInTheDocument();

    rerender(<TypeChangePreviewRelations entityId="malware-1" newType="Intrusion-Set" />);

    expect(screen.queryByText('CVE-0')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'View all relations' })).toBeInTheDocument();
  });
});
