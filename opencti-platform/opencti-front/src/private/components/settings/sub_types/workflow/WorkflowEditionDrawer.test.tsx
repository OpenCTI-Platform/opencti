import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { screen } from '@testing-library/react';
import type { Node, Edge } from 'reactflow';
import WorkflowEditionDrawer from './WorkflowEditionDrawer';
import testRender from '../../../../../utils/tests/test-render';
import { WorkflowNodeType } from './utils';
import { OVERLAY_POPUP_Z_INDEX } from '../../../../../components/graph/utils/useGraphFullscreen';

const mocks = vi.hoisted(() => ({
  nodes: [] as unknown[],
  isStatus: true,
  statusFormProps: {} as Record<string, unknown>,
}));

vi.mock('reactflow', async () => ({
  ...(await vi.importActual<Record<string, unknown>>('reactflow')),
  useReactFlow: () => ({ getNodes: () => mocks.nodes, getEdges: () => [] }),
}));

vi.mock('./hooks/useWorkflowForm', () => ({
  useWorkflowForm: () => ({
    drawerTitle: 'Drawer',
    isStatus: mocks.isStatus,
    isNewStatus: false,
    onSubmit: vi.fn(),
    onDelete: vi.fn(),
    validationSchema: undefined,
  }),
}));

vi.mock('./StatusForm', () => ({
  default: (props: Record<string, unknown>) => {
    mocks.statusFormProps = props;
    return <div data-testid="status-form" />;
  },
}));

vi.mock('./TransitionForm', () => ({
  default: () => <div data-testid="transition-form" />,
}));

const statusNode = (id: string): Node => ({ id, type: WorkflowNodeType.status, position: { x: 0, y: 0 }, data: { statusTemplate: { id } } });
const placeholder: Node = { id: 'new', type: WorkflowNodeType.placeholder, position: { x: 0, y: 0 }, data: {} };

const renderDrawer = (selectedElement: Node | Edge) => testRender(
  <WorkflowEditionDrawer open selectedElement={selectedElement} onClose={vi.fn()} entityType="Report" />,
);

describe('WorkflowEditionDrawer – statuses already in the workflow', () => {
  beforeEach(() => {
    mocks.isStatus = true;
    mocks.statusFormProps = {};
    mocks.nodes = [statusNode('a'), statusNode('b'), placeholder];
  });

  it('reserves every status of the workflow when adding a new status', () => {
    renderDrawer(placeholder);
    expect(mocks.statusFormProps.usedStatusTemplateIds).toEqual(['a', 'b']);
  });

  it('keeps the edited status own template selectable', () => {
    renderDrawer(statusNode('a'));
    expect(mocks.statusFormProps.usedStatusTemplateIds).toEqual(['b']);
  });

  it('passes nothing for a transition', () => {
    mocks.isStatus = false;
    renderDrawer({ id: 'e1', source: 'a', target: 'b', data: {} } as Edge);
    expect(mocks.statusFormProps.usedStatusTemplateIds).toBeUndefined();
  });
});

describe('WorkflowEditionDrawer – layering', () => {
  const drawerRoot = () => screen.getByRole('dialog', { name: 'Drawer', hidden: true }).closest('.MuiDrawer-root') as HTMLElement;

  beforeEach(() => {
    mocks.isStatus = true;
    mocks.nodes = [];
  });

  it('opens over the full-screen overlay when given the popup layer', () => {
    testRender(<WorkflowEditionDrawer open selectedElement={placeholder} onClose={vi.fn()} entityType="Report" popupZIndex={OVERLAY_POPUP_Z_INDEX} />);
    expect(getComputedStyle(drawerRoot()).zIndex).toBe(String(OVERLAY_POPUP_Z_INDEX));
  });

  it('keeps the default drawer layer without it', () => {
    renderDrawer(placeholder);
    expect(getComputedStyle(drawerRoot()).zIndex).toBe('1202');
  });
});
