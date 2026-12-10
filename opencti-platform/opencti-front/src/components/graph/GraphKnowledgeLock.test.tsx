import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen } from '@testing-library/react';
import testRender from '../../utils/tests/test-render';
import { graphNode } from '../../utils/tests/graphTestData';
import { GraphProvider } from './GraphContext';
import Graph from './Graph';
import type { GraphNode } from './graph.types';
import type { ObjectToParse } from './utils/useGraphParser';

// The canvas cannot draw in jsdom: the library stands in, keeping the handlers the graph gives it.
const canvas = vi.hoisted(() => ({ onNodeClick: undefined as undefined | ((node: GraphNode, event: Partial<MouseEvent>) => void) }));
vi.mock('react-force-graph-2d', async () => {
  const { forwardRef } = await import('react');
  return {
    default: forwardRef((props: { onNodeClick: typeof canvas.onNodeClick }, _ref) => {
      canvas.onNodeClick = props.onNodeClick;
      return null;
    }),
  };
});
vi.mock('react-force-graph-3d', () => ({ default: () => null }));
// The drag drawing a relationship between two entities with the right button: only whether it listens matters here.
const relationDrag = vi.hoisted(() => ({ activated: undefined as boolean | undefined }));
vi.mock('./components/RelationSelection', () => ({
  default: ({ activated }: { activated: boolean }) => {
    relationDrag.activated = activated;
    return null;
  },
}));
vi.mock('../../utils/hooks/useResizeObserver', () => ({ default: () => ({ width: 800, height: 600 }) }));

const lock = vi.hoisted(() => ({ locked: false }));
vi.mock('./utils/useKnowledgeLocked', () => ({ default: () => lock.locked }));

const click = { ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, button: 0 };
const emotet = { id: 'malware', entity_type: 'Malware', name: 'Emotet', parent_types: ['Stix-Domain-Object'] } as unknown as ObjectToParse;
const apt = { id: 'intrusion-set', entity_type: 'Intrusion-Set', name: 'APT-X', parent_types: ['Stix-Domain-Object'] } as unknown as ObjectToParse;

// A knowledge graph (report, entity): no context.
const renderKnowledgeGraph = () => {
  const parentRef = { current: document.createElement('div') };
  return testRender(
    <GraphProvider objects={[emotet, apt]}>
      <Graph parentRef={parentRef} />
    </GraphProvider>,
  );
};

const openSelectionMenu = () => {
  const { container } = renderKnowledgeGraph();
  act(() => {
    canvas.onNodeClick?.(graphNode({ id: 'malware' }), click);
    canvas.onNodeClick?.(graphNode({ id: 'intrusion-set' }), { ...click, shiftKey: true });
  });
  container.querySelectorAll('div').forEach((element) => fireEvent.mouseEnter(element));
  fireEvent.keyDown(document, { key: 'F10', shiftKey: true });
};

describe('Graph with knowledge locked', () => {
  beforeEach(() => {
    lock.locked = false;
    relationDrag.activated = undefined;
  });

  it('offers creating a relationship and draws relationships when not locked', async () => {
    openSelectionMenu();
    expect(await screen.findByRole('menuitem', { name: /^Create a relationship/ })).toBeInTheDocument();
    expect(relationDrag.activated).toBe(true);
  });

  it('neither offers creating a relationship nor draws relationships when locked', async () => {
    lock.locked = true;
    openSelectionMenu();
    await screen.findByRole('menuitem', { name: /^Hide/ });
    expect(screen.queryByRole('menuitem', { name: /^Create a relationship/ })).not.toBeInTheDocument();
    expect(relationDrag.activated).toBe(false);
  });
});
