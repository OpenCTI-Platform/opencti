import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { OperationDescriptor } from 'relay-runtime';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { GraphLink, GraphNode } from '../../../../components/graph/graph.types';
import { FieldOption } from '../../../../utils/field';
import InvestigationExpandDialogContent, { InvestigationExpandTypeOptions } from './InvestigationExpandDialogContent';

const distributions: Record<string, { label: string; value: number }[]> = {
  InvestigationExpandFormTargetsDistributionFromQuery: [{ label: 'Malware', value: 2 }, { label: 'User', value: 1 }],
  InvestigationExpandFormTargetsDistributionToQuery: [{ label: 'Malware', value: 1 }, { label: 'Indicator', value: 4 }],
  InvestigationExpandFormRelDistributionQuery: [{ label: 'uses', value: 3 }, { label: 'indicates', value: 4 }, { label: 'created-by', value: 1 }],
};

const userContext = createMockUserContext({
  schema: {
    scrs: [{ id: 'uses', label: 'uses' }, { id: 'indicates', label: 'indicates' }],
    schemaRelationsRefTypesMapping: new Map([['Malware', [{ name: 'createdBy', toTypes: ['Identity', 'User'] }]]]),
  },
});

const list = (options: FieldOption[]) => options.map(({ label, value }) => `${value}=${label}`).join(', ');

const renderOptions = (selectedIds: string[], links: GraphLink[] = []) => {
  const queried: { name: string; ids: unknown }[] = [];
  const { relayEnv } = testRender(
    <InvestigationExpandTypeOptions links={links} selectedIds={selectedIds}>
      {(targets, relationships) => (
        <>
          <p>{`targets: ${list(targets)}`}</p>
          <p>{`relationships: ${list(relationships)}`}</p>
        </>
      )}
    </InvestigationExpandTypeOptions>,
    { userContext },
  );
  const resolve = () => {
    relayEnv.mock.getAllOperations().forEach((operation: OperationDescriptor) => {
      const { name } = operation.request.node.params;
      queried.push({ name, ids: operation.request.variables.ids });
      relayEnv.mock.resolve(operation, { data: { stixRelationshipsDistribution: distributions[name] } });
    });
  };
  return { resolve, queried };
};

describe('InvestigationExpandTypeOptions', () => {
  it('disables Expand again when the last selected target is cleared in the graph dialog', async () => {
    const { relayEnv } = testRender(
      <InvestigationExpandDialogContent
        links={[]}
        selectedNodes={[{ id: 'malware-1' } as GraphNode]}
        onSubmit={vi.fn()}
        onReset={vi.fn()}
      />,
      { userContext },
    );
    relayEnv.mock.getAllOperations().forEach((operation: OperationDescriptor) => {
      expect(operation.request.variables.ids).toEqual(['malware-1']);
      relayEnv.mock.resolve(operation, { data: { stixRelationshipsDistribution: distributions[operation.request.node.params.name] } });
    });
    const target = await screen.findByRole('checkbox', { name: 'Indicator (4)' });
    const expand = screen.getByRole('button', { name: 'Expand' });
    expect(expand).toBeDisabled();
    fireEvent.click(target);
    await waitFor(() => expect(expand).toBeEnabled());
    fireEvent.click(target);
    await waitFor(() => expect(expand).toBeDisabled());
  });

  it('counts the targets and relationships around the given ids, both directions merged, without users', async () => {
    const { resolve, queried } = renderOptions(['malware-1', 'tool-1']);
    resolve();

    expect(await screen.findByText('targets: Indicator=Indicator (4), Malware=Malware (3)')).toBeInTheDocument();
    expect(screen.getByText('relationships: indicates=indicates (4), uses=uses (3)')).toBeInTheDocument();
    expect(queried.map(({ ids }) => ids)).toEqual([['malware-1', 'tool-1'], ['malware-1', 'tool-1'], ['malware-1', 'tool-1']]);
  });

  it('gives the final lists as soon as the counts are there, never empty or uncorrected ones', async () => {
    const link = { id: 'rel-1', entity_type: 'indicates', source: { id: 'indicator-1', entity_type: 'Indicator' }, target: { id: 'malware-1', entity_type: 'Malware' } };
    const links = [link];
    const selectedIds = ['malware-1'];
    const given = new Set<string>();
    const { relayEnv } = testRender(
      <InvestigationExpandTypeOptions links={links} selectedIds={selectedIds}>
        {(targets) => {
          given.add(list(targets));
          return <p>counted</p>;
        }}
      </InvestigationExpandTypeOptions>,
      { userContext },
    );
    relayEnv.mock.getAllOperations().forEach((operation: OperationDescriptor) => {
      relayEnv.mock.resolve(operation, { data: { stixRelationshipsDistribution: distributions[operation.request.node.params.name] } });
    });

    await screen.findByText('counted');
    expect([...given]).toEqual(['Indicator=Indicator (3), Malware=Malware (3)']);
  });

  it('says when the target is itself a relationship', async () => {
    const { relayEnv } = testRender(
      <InvestigationExpandTypeOptions links={[]} selectedIds={['indicator-1']}>
        {(targets) => <p>{`targets: ${list(targets)}`}</p>}
      </InvestigationExpandTypeOptions>,
      { userContext },
    );
    relayEnv.mock.getAllOperations().forEach((operation: OperationDescriptor) => {
      const toTargets = operation.request.node.params.name === 'InvestigationExpandFormTargetsDistributionFromQuery';
      relayEnv.mock.resolve(operation, { data: { stixRelationshipsDistribution: toTargets ? [{ label: 'uses', value: 2 }] : [] } });
    });

    expect(await screen.findByText('targets: uses=uses (Relationship) (2)')).toBeInTheDocument();
  });

  it('leaves out what is already linked to the given ids', async () => {
    const malware = { id: 'malware-1', entity_type: 'Malware' };
    const indicator = { id: 'indicator-1', entity_type: 'Indicator' };
    const link = { id: 'rel-1', entity_type: 'indicates', source: indicator, target: malware } as unknown as GraphLink;
    const { resolve } = renderOptions(['malware-1'], [link]);
    resolve();

    expect(await screen.findByText('targets: Indicator=Indicator (3), Malware=Malware (3)')).toBeInTheDocument();
    expect(screen.getByText('relationships: uses=uses (3), indicates=indicates (3)')).toBeInTheDocument();
  });
});
