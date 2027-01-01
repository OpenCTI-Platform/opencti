import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import StixCoreRelationshipInference from './StixCoreRelationshipInference';

const buildGraphDataMock = vi.fn((objects) => ({ nodes: objects, links: [] }));

vi.mock('../../../../components/graph/utils/useGraphParser', () => ({
  default: () => ({
    buildGraphData: buildGraphDataMock,
  }),
}));

vi.mock('../../../../components/graph/SimpleGraph2D', () => ({
  default: ({ graphData }: { graphData: { nodes: unknown[] } }) => (
    <div data-testid="simple-graph-2d">{graphData.nodes.length}</div>
  ),
}));

vi.mock('../../../../components/markdownDisplay/MarkdownDisplay', () => ({
  default: ({ content }: { content: string }) => <div>{content}</div>,
}));

const baseRelationship = {
  id: 'rel-inferred-1',
  entity_type: 'stix-sighting-relationship',
  fromId: 'from-1',
  fromType: 'IPv4-Addr',
  from: {
    id: 'from-1',
    name: '1.2.3.4',
    entity_type: 'IPv4-Addr',
    parent_types: ['Stix-Cyber-Observable'],
  },
  toId: 'to-1',
  toType: 'Identity',
  to: {
    id: 'to-1',
    name: 'Org A',
    entity_type: 'Identity',
    parent_types: ['Stix-Domain-Object'],
  },
};

const validExplanation = {
  id: 'exp-1',
  entity_type: 'stix-core-relationship',
  fromId: 'exp-from-1',
  fromType: 'Indicator',
  from: {
    id: 'exp-from-1',
    name: 'Indicator 1',
    entity_type: 'Indicator',
    parent_types: ['Stix-Domain-Object'],
  },
  toId: 'exp-to-1',
  toType: 'Malware',
  to: null,
};

describe('StixCoreRelationshipInference', () => {
  beforeEach(() => {
    buildGraphDataMock.mockClear();
  });

  it('skips null explanation elements without crashing and completes restricted endpoints', () => {
    const inference = {
      rule: {
        id: 'rule-1',
        name: 'Sightings of observables via observed data',
        description: 'Rule description',
      },
      explanation: [null, validExplanation],
    };

    const { getByTestId, getByText } = testRender(
      <StixCoreRelationshipInference
        stixRelationship={baseRelationship}
        inference={inference}
      />,
    );

    expect(getByText('Sightings of observables via observed data')).toBeTruthy();
    expect(getByTestId('simple-graph-2d')).toBeTruthy();
    expect(buildGraphDataMock).toHaveBeenCalledTimes(1);

    const passedObjects = buildGraphDataMock.mock.calls[0][0];
    expect(passedObjects).toHaveLength(6);
    expect(passedObjects[3]).toMatchObject({
      id: 'exp-1',
      to: {
        id: 'exp-to-1',
        name: 'Restricted',
        entity_type: 'Malware',
        parent_types: [],
      },
    });
  });

  it('renders when all explanation elements are null', () => {
    const inference = {
      rule: {
        id: 'rule-2',
        name: 'Rule with deleted explanations',
        description: 'Rule description',
      },
      explanation: [null, null],
    };

    const { getByTestId } = testRender(
      <StixCoreRelationshipInference
        stixRelationship={baseRelationship}
        inference={inference}
      />,
    );

    expect(getByTestId('simple-graph-2d')).toBeTruthy();
    expect(buildGraphDataMock).toHaveBeenCalledTimes(1);
    const passedObjects = buildGraphDataMock.mock.calls[0][0];
    expect(passedObjects).toHaveLength(3);
  });
});
