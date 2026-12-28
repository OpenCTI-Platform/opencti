import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import TypeChangePreviewRelations, { RELATIONS_PER_GROUP } from './TypeChangePreviewRelations';
import type { TypeChangePreviewRelationGroupData } from './typeChangePreviewUtils';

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

const exploits: TypeChangePreviewRelationGroupData = {
  action: 'changed', relationshipType: 'exploits', newRelationshipType: 'targets', otherType: 'Vulnerability', side: 'from', count: 60, combined: 0,
};
const uses: TypeChangePreviewRelationGroupData = {
  action: 'kept', relationshipType: 'uses', newRelationshipType: null, otherType: 'Attack-Pattern', side: 'from', count: 1, combined: 0,
};

// A page of a group: exploits has 60 relations (CVE-0 to CVE-59), uses one (T1059); the cursor is the index of the next one
const page = (variables: { relationshipType: string; after?: string | null }) => {
  const total = variables.relationshipType === 'exploits' ? 60 : 1;
  const start = variables.after ? Number(variables.after) : 0;
  const end = Math.min(start + RELATIONS_PER_GROUP, total);
  const name = (i: number) => (variables.relationshipType === 'exploits' ? `CVE-${i}` : 'T1059');
  return {
    stixDomainObjectChangeTypePreviewRelations: {
      pageInfo: { endCursor: String(end), hasNextPage: end < total, globalCount: total },
      edges: Array.from({ length: end - start }, (_, k) => ({
        node: { id: `${variables.relationshipType}-${start + k}`, from: { id: 'malware-1', representative: { main: 'Emotet' } }, to: { id: `to-${start + k}`, representative: { main: name(start + k) } } },
      })),
    },
  };
};

const openRelations = async () => {
  const rendered = testRender(<TypeChangePreviewRelations entityId="malware-1" groups={[exploits, uses]} />);
  await rendered.user.click(screen.getByRole('button', { name: 'View all relations' }));
  return rendered;
};

describe('RFC-OCTI-0013/TST-005 TypeChangePreviewRelations', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.readRelations.mockImplementation(async (variables: { relationshipType: string; after?: string | null }) => page(variables));
  });

  it('loads the first page of each group, with its own query', async () => {
    await openRelations();

    expect(await screen.findByText('CVE-49')).toBeInTheDocument();
    expect(screen.getByText('T1059')).toBeInTheDocument();
    expect(mocks.readRelations).toHaveBeenCalledWith(expect.objectContaining({ relationshipType: 'exploits', side: 'from', otherType: 'Vulnerability', after: null }));
    expect(mocks.readRelations).toHaveBeenCalledWith(expect.objectContaining({ relationshipType: 'uses', otherType: 'Attack-Pattern', after: null }));
  });

  it('shows the next page of one group only, from its cursor', async () => {
    const { user } = await openRelations();
    expect(await screen.findByText('CVE-49')).toBeInTheDocument();
    expect(screen.queryByText('CVE-50')).not.toBeInTheDocument();
    mocks.readRelations.mockClear();

    await user.click(screen.getByRole('button', { name: 'Show more' }));

    expect(await screen.findByText('CVE-59')).toBeInTheDocument();
    expect(screen.getByText('CVE-0')).toBeInTheDocument();
    expect(mocks.readRelations).toHaveBeenCalledTimes(1);
    expect(mocks.readRelations).toHaveBeenCalledWith(expect.objectContaining({ relationshipType: 'exploits', after: '50' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Show more' })).not.toBeInTheDocument());
  });

  it('offers a retry when a group fails to load', async () => {
    mocks.readRelations.mockImplementation(async (variables: { relationshipType: string; after?: string | null }) => {
      if (variables.relationshipType === 'exploits' && mocks.readRelations.mock.calls.filter(([v]) => v.relationshipType === 'exploits').length === 1) {
        throw new Error('Network error');
      }
      return page(variables);
    });
    const { user } = await openRelations();

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByText('T1059')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('CVE-0')).toBeInTheDocument();
  });
});
