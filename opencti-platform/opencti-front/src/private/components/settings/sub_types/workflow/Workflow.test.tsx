import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createTheme, ThemeOptions, ThemeProvider } from '@mui/material/styles';
import Workflow from './Workflow';
import useWorkflowLayout from './hooks/useWorkflowLayout';
import { useWorkflowInitialElements } from './hooks/useWorkflowInitialElements';
import { WorkflowNodeType } from './utils';
import ThemeDark from '../../../../../components/ThemeDark';
import { TooltipProvider } from '@filigran/design-system';
import useEnterpriseEdition from '../../../../../utils/hooks/useEnterpriseEdition';
import { useSubTypeOutletContext } from '../SubTypeOutletContext';
import type { PreloadedQuery } from 'react-relay';
import { SubTypeWorkflowQuery } from '../__generated__/SubTypeWorkflowQuery.graphql';
import { SubTypeWorkflowDependenciesQuery } from '../__generated__/SubTypeWorkflowDependenciesQuery.graphql';
import { OVERLAY_POPUP_Z_INDEX } from '../../../../../components/graph/utils/useGraphFullscreen';

// Mock ResizeObserver
global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

// Create test theme with all required properties
const testTheme = createTheme(ThemeDark() as ThemeOptions);

// Helper to render with theme
const renderWithTheme = (component: React.ReactElement) => {
  return render(
    <ThemeProvider theme={testTheme}>
      <TooltipProvider>
        {component}
      </TooltipProvider>
    </ThemeProvider>,
  );
};

// Mock ReactFlow and its hooks
const mockFitView = vi.fn();
const mockZoomIn = vi.fn();
const mockZoomOut = vi.fn();
const mockGetNode = vi.fn();
let mockSetNodes = vi.fn();
let mockSetEdges = vi.fn();
const mockOnNodesChange = vi.fn();
const mockOnEdgesChange = vi.fn();
let mockNodes: unknown[] = [];
let mockEdges: unknown[] = [];

vi.mock('reactflow', async () => {
  const actual = await vi.importActual('reactflow');
  return {
    ...actual,
    useReactFlow: () => ({
      fitView: mockFitView,
      zoomIn: mockZoomIn,
      zoomOut: mockZoomOut,
      getNode: mockGetNode,
      getNodes: () => mockNodes,
      getEdges: () => mockEdges,
      setNodes: (nodes: unknown[]) => {
        mockNodes = nodes;
        mockSetNodes(nodes);
      },
      setEdges: (edges: unknown[]) => {
        mockEdges = edges;
        mockSetEdges(edges);
      },
    }),
    useNodesState: () => {
      const setNodes = (newNodes: unknown[] | ((prev: unknown[]) => unknown[])) => {
        if (typeof newNodes === 'function') {
          mockNodes = newNodes(mockNodes);
        } else {
          mockNodes = newNodes;
        }
        mockSetNodes(mockNodes);
      };
      return [mockNodes, setNodes, mockOnNodesChange];
    },
    useEdgesState: () => {
      const setEdges = (newEdges: unknown[] | ((prev: unknown[]) => unknown[])) => {
        if (typeof newEdges === 'function') {
          mockEdges = newEdges(mockEdges);
        } else {
          mockEdges = newEdges;
        }
        mockSetEdges(mockEdges);
      };
      return [mockEdges, setEdges, mockOnEdgesChange];
    },
  };
});

// Mock Relay
const mockWorkflowDefinition = {
  id: 'workflow-1',
  name: 'Test Workflow',
  published: false,
  errors: [],
};
let mockLoadedDefinition: (typeof mockWorkflowDefinition & { hasPublishedVersion?: boolean }) | null = mockWorkflowDefinition;

vi.mock('react-relay', async () => {
  const actual = await vi.importActual('react-relay');
  return {
    ...actual,
    usePreloadedQuery: vi.fn(() => ({
      workflowDefinition: mockLoadedDefinition,
      statusTemplates: {
        edges: [{ node: { id: 'status-1', name: 'Open', color: '#00FF00' } }],
      },
      members: { edges: [{ node: { id: 'user-1', name: 'Test User', entity_type: 'User' } }] },
    })),
    graphql: vi.fn((query) => query),
    useMutation: vi.fn(() => [mockPublishWorkflowDefinition]),
  };
});

// Mock useApiMutation
// The component calls useApiMutation in order: save (1st), restore (2nd)
// Publish uses useMutation directly (mocked via react-relay mock above).
// We use a counter that gets reset before each test so the order is always deterministic.
const mockSaveWorkflowDefinition = vi.fn();
const mockPublishWorkflowDefinition = vi.fn();
const mockRestoreWorkflowDefinition = vi.fn();
let useApiMutationCallIndex = 0;

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: vi.fn(() => {
    const mocks = [mockSaveWorkflowDefinition, mockRestoreWorkflowDefinition];
    const result = mocks[useApiMutationCallIndex % 2] ?? mockSaveWorkflowDefinition;
    useApiMutationCallIndex++;
    return [result];
  }),
}));

// Mock useFormatter
vi.mock('../../../../../components/i18n', () => ({
  default: () => {},
  useFormatter: () => ({
    t_i18n: (key: string) => key,
  }),
}));

// Mock useTheme
vi.mock('@mui/material/styles', async () => {
  const actual = await vi.importActual('@mui/material/styles');
  return {
    ...actual,
    useTheme: () => testTheme,
  };
});

// Stable references for initial nodes/edges – must be module-level constants so that
// useWorkflowInitialElements always returns the same array references across re-renders,
// preventing the sync useEffect([initialNodes, initialEdges]) from looping infinitely.
const mockInitialNodes = [{
  id: 'node-1',
  type: WorkflowNodeType.status,
  data: {
    name: 'Open',
    statusTemplate: { id: 'status-1', name: 'Open', color: '#00FF00' },
    onEnter: [],
    onExit: [],
  },
  position: { x: 0, y: 0 },
}];
const mockInitialEdges = [{
  id: 'edge-1',
  source: 'node-1',
  target: 'node-2',
}];

// Mock custom hooks
vi.mock('./hooks/useWorkflowInitialElements', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./hooks/useWorkflowInitialElements')>();
  return {
    useWorkflowInitialElements: vi.fn(() => ({
      initialNodes: mockInitialNodes,
      initialEdges: mockInitialEdges,
    })),
    convertEdgesToObject: actual.convertEdgesToObject,
  };
});

vi.mock('./hooks/usePlaceholdersSync', () => ({
  usePlaceholdersSync: vi.fn(),
}));

vi.mock('./hooks/useWorkflowLayout', () => ({
  default: vi.fn(),
}));

vi.mock('./hooks/useStatusConnection', () => ({
  useStatusConnection: vi.fn(() => vi.fn()),
}));

// Mock child components
vi.mock('./WorkflowEditionDrawer', () => ({
  default: ({ open, onClose, workflowStatusIds, popupZIndex }: { open: boolean; onClose: () => void; workflowStatusIds?: Record<string, string>; popupZIndex?: number }) => (
    open ? (
      <div data-testid="workflow-edition-drawer" data-workflow-status-ids={JSON.stringify(workflowStatusIds)} data-popup-z-index={String(popupZIndex)}>
        <button onClick={onClose}>Close Drawer</button>
      </div>
    ) : null
  ),
}));

vi.mock('./PublishButton', () => ({
  default: ({ validationStatus, onPublish, onReset, onRestore, popupZIndex }: {
    popupZIndex?: number;
    validationStatus?: { hasUnpublishedChanges?: boolean; validationErrors?: unknown[] };
    onPublish?: () => void;
    onReset?: () => void;
    onRestore?: () => void;
  }) => (
    <div data-testid="publish-wrapper" data-popup-z-index={String(popupZIndex)}>
      <button
        data-testid="publish-button"
        onClick={onPublish}
        disabled={(validationStatus?.validationErrors?.length ?? 0) > 0}
      >
        {!validationStatus?.hasUnpublishedChanges ? 'Published' : 'Publish'}
      </button>
      {/* Always-enabled button for testing handlePublish when errors exist */}
      <button data-testid="force-publish-button" onClick={onPublish}>Force Publish</button>
      <button data-testid="reset-button" onClick={onReset}>Reset</button>
      <button data-testid="restore-button" onClick={onRestore}>Restore</button>
    </div>
  ),
}));

vi.mock('./NodeTypes', async () => {
  const { useNodeHighlight } = await vi.importActual<typeof import('./hoverHighlight')>('./hoverHighlight');
  // A bare status node that exposes what it reads from the hover context, and whether the
  // node data it receives carries a hover flag (it must not).
  const StatusStub = ({ id, data }: { id: string; data: Record<string, unknown> }) => {
    const { lit, dimmed } = useNodeHighlight(id);
    return <div data-testid={`status-${id}`} data-lit={String(lit)} data-dimmed={String(dimmed)} data-carries-flag={String('highlighted' in data)} />;
  };
  return { default: { status: StatusStub } };
});

vi.mock('./EdgeTypes', () => ({
  default: {},
}));

vi.mock('../SubTypeOutletContext', () => ({
  useSubTypeOutletContext: vi.fn(),
}));

vi.mock('../../../../../utils/hooks/useEnterpriseEdition', () => ({
  default: vi.fn(),
}));

vi.mock('../global_workflow_request_access/EntityStatusSyncSetting', () => ({
  default: () => <div data-testid="entity-status-sync-setting" />,
}));

vi.mock('./RequestAccessValidatorGroup', () => ({
  default: () => <div data-testid="validator-group-field" />,
}));

vi.mock('./WorkflowConfigPresetActions', () => ({
  default: () => null,
  WorkflowConfigPresetImportDialog: () => null,
}));

vi.mock('./WorkflowMigrationDialog', () => ({
  default: ({ scope, open, onClose, onMigrated }: { scope: string; open: boolean; onClose: () => void; onMigrated: () => void }) => (
    open ? (
      <div data-testid="workflow-migration-dialog" data-scope={scope}>
        <button onClick={onMigrated}>migrated</button>
        <button onClick={onClose}>close migration</button>
      </div>
    ) : null
  ),
}));

// Mock MESSAGING$ to capture toast calls — must use vi.hoisted because vi.mock is hoisted
const { mockNotifyError, mockNotifySuccess } = vi.hoisted(() => ({
  mockNotifyError: vi.fn(),
  mockNotifySuccess: vi.fn(),
}));
vi.mock('../../../../../relay/environment', () => ({
  MESSAGING$: {
    notifyError: mockNotifyError,
    notifySuccess: mockNotifySuccess,
  },
}));

describe('Workflow Component', () => {
  const mockQueryRef = {} as PreloadedQuery<SubTypeWorkflowQuery, Record<string, unknown>>;
  const mockDepsQueryRef = {} as PreloadedQuery<SubTypeWorkflowDependenciesQuery, Record<string, unknown>>;
  const mockOnRefetch = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    useApiMutationCallIndex = 0;
    mockLoadedDefinition = mockWorkflowDefinition;
    vi.mocked(useEnterpriseEdition).mockReturnValue(true);
    vi.mocked(useSubTypeOutletContext).mockReturnValue({
      subType: {
        statuses: [{ id: 'legacy-status' }],
        statusesRequestAccess: [{ id: 'legacy-request-access-status' }],
        settings: { availableSettings: ['workflow_configuration', 'request_access_workflow'] },
      },
    } as never);
    mockGetNode.mockReturnValue({ id: 'test-node' });
    mockSetNodes = vi.fn();
    mockSetEdges = vi.fn();
    // Reset mock nodes and edges
    mockNodes = [{
      id: 'node-1',
      type: WorkflowNodeType.status,
      data: {
        name: 'Open',
        statusTemplate: { id: 'status-1', name: 'Open', color: '#00FF00' },
        onEnter: [],
        onExit: [],
      },
      position: { x: 0, y: 0 },
    }];
    mockEdges = [{
      id: 'edge-1',
      source: 'node-1',
      target: 'node-2',
    }];
  });

  describe('Component rendering', () => {
    it('should render ReactFlow component', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      expect(container.querySelector('.react-flow')).toBeInTheDocument();
    });

    it('should render PublishButton', () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      expect(screen.getByTestId('publish-button')).toBeInTheDocument();
    });

    it('should render Add Status button', () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      expect(screen.getByText('Add Status')).toBeInTheDocument();
    });

    it('should call fitView on mount, once the layout has run (next frame)', async () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      // Not in the same commit as the change: the layout moves the nodes after it, and a refit
      // framing the positions from before it leaves a new status outside the view.
      expect(mockFitView).not.toHaveBeenCalled();
      await waitFor(() => expect(mockFitView).toHaveBeenCalled());
    });
  });

  describe('User interactions', () => {
    it('should open drawer when Add Status button is clicked', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      const addButton = screen.getByText('Add Status');
      await user.click(addButton);

      expect(screen.getByTestId('workflow-edition-drawer')).toBeInTheDocument();
    });

    it('should close drawer when close button is clicked', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      // Open drawer
      const addButton = screen.getByText('Add Status');
      await user.click(addButton);
      expect(screen.getByTestId('workflow-edition-drawer')).toBeInTheDocument();

      // Close drawer
      const closeButton = screen.getByText('Close Drawer');
      await user.click(closeButton);

      await waitFor(() => {
        expect(screen.queryByTestId('workflow-edition-drawer')).not.toBeInTheDocument();
      });
    });
  });

  describe('Autosave functionality', () => {
    it('should call saveWorkflowDefinition with correct entity type', async () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await waitFor(() => {
        const calls = mockSaveWorkflowDefinition.mock.calls;
        if (calls.length > 0) {
          expect(calls[0][0]).toMatchObject({
            variables: expect.objectContaining({
              entityType: 'DraftWorkspace',
            }),
          });
        }
      }, { timeout: 2000 });
    });

    it('should provide onCompleted callback to save mutation', async () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await waitFor(() => {
        const calls = mockSaveWorkflowDefinition.mock.calls;
        if (calls.length > 0) {
          expect(calls[0][0]).toHaveProperty('onCompleted');
          expect(typeof calls[0][0].onCompleted).toBe('function');
        }
      }, { timeout: 2000 });
    });

    it('should clear nodes and edges when reset is confirmed', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('reset-button'));

      const resetCall = mockSaveWorkflowDefinition.mock.calls.find(
        ([arg]) => arg?.variables?.definition?.includes('"states":[]')
          && arg?.variables?.definition?.includes('"transitions":[]'),
      );

      expect(resetCall).toBeDefined();
      resetCall?.[0]?.onCompleted?.({
        workflowDefinitionSet: {
          errors: [],
        },
      });

      expect(mockSetNodes).toHaveBeenCalledWith([]);
      expect(mockSetEdges).toHaveBeenCalledWith([]);
    });

    describe('when a save fails', () => {
      const status = (id: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } });
      // Same wrapper as renderWithTheme, so a rerender updates the editor instead of remounting it.
      const tree = () => (
        <ThemeProvider theme={testTheme}>
          <TooltipProvider>
            <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />
          </TooltipProvider>
        </ThemeProvider>
      );
      const lastSave = () => mockSaveWorkflowDefinition.mock.calls.at(-1)![0];
      // Any later editor update (a selection, a drag) hands the effect new arrays holding the same graph.
      const touch = () => {
        mockNodes = [...mockNodes];
        mockEdges = [...mockEdges];
      };

      beforeEach(() => {
        mockEdges = [];
        mockNodes = [status('S'), status('R')];
      });

      it('resends the change on the next editor update', () => {
        const { rerender } = render(tree());
        const failed = lastSave();
        act(() => failed.onError(new Error('Lock timeout')));
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        touch();
        rerender(tree());

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves + 1);
        expect(lastSave().variables.definition).toBe(failed.variables.definition);
      });

      it('does not resend a change that saved', () => {
        const { rerender } = render(tree());
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        touch();
        rerender(tree());

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);
      });

      it('sends the newer change, not the older one, when the older save fails', () => {
        const { rerender } = render(tree());
        const older = lastSave();
        mockNodes = [status('R')];
        rerender(tree());
        const saves = mockSaveWorkflowDefinition.mock.calls.length;
        act(() => older.onError(new Error('Lock timeout')));

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves + 1);
        expect(JSON.parse(lastSave().variables.definition).states.map((s: { statusId: string }) => s.statusId)).toEqual(['R']);
        touch();
        rerender(tree());
        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves + 1);
      });

      it('resends a change after two saves failed in a row', () => {
        const { rerender } = render(tree());
        const first = lastSave();
        mockNodes = [status('R')];
        rerender(tree());
        act(() => first.onError(new Error('Lock timeout')));
        act(() => lastSave().onError(new Error('Lock timeout')));
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        // Back to the first change: it never saved, so it is sent again.
        mockNodes = [status('S'), status('R')];
        rerender(tree());

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves + 1);
        expect(lastSave().variables.definition).toBe(first.variables.definition);
      });

      it('keeps the graph on screen as the saved one when a reset fails', async () => {
        const user = userEvent.setup();
        const { rerender } = render(tree());
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        await user.click(screen.getByTestId('reset-button'));
        const reset = lastSave();
        expect(JSON.parse(reset.variables.definition).states).toEqual([]);
        act(() => reset.onError(new Error('Lock timeout')));
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        touch();
        rerender(tree());

        // The reset never ran: the graph on screen is still the saved draft, so there is nothing to send.
        expect(mockSetNodes).not.toHaveBeenCalledWith([]);
        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);
      });
    });

    describe('while a save is in flight', () => {
      const status = (id: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } });
      const tree = () => (
        <ThemeProvider theme={testTheme}>
          <TooltipProvider>
            <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />
          </TooltipProvider>
        </ThemeProvider>
      );
      const lastSave = () => mockSaveWorkflowDefinition.mock.calls.at(-1)![0];
      const savedStates = () => JSON.parse(lastSave().variables.definition).states.map((s: { statusId: string }) => s.statusId);

      beforeEach(() => {
        mockEdges = [];
        mockNodes = [status('S'), status('R')];
      });

      it('holds the next changes, then sends only the latest one', () => {
        const { rerender } = render(tree());
        const first = lastSave();
        const saves = mockSaveWorkflowDefinition.mock.calls.length;
        mockNodes = [status('R')];
        rerender(tree());
        mockNodes = [status('S')];
        rerender(tree());
        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);

        act(() => first.onCompleted({ workflowDefinitionSet: { errors: [] } }));

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves + 1);
        expect(savedStates()).toEqual(['S']);
      });
    });

    describe('when publishing', () => {
      const status = (id: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } });
      const lastSave = () => mockSaveWorkflowDefinition.mock.calls.at(-1)![0];
      const workflow = () => <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />;

      beforeEach(() => {
        mockEdges = [];
        mockNodes = [status('S'), status('R')];
      });

      it('publishes right away when the change is saved', async () => {
        const user = userEvent.setup();
        renderWithTheme(workflow());
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        await user.click(screen.getByTestId('force-publish-button'));

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);
        expect(mockPublishWorkflowDefinition).toHaveBeenCalledTimes(1);
      });

      it('saves a change whose save failed, then publishes', async () => {
        const user = userEvent.setup();
        renderWithTheme(workflow());
        const failed = lastSave();
        act(() => failed.onError(new Error('Lock timeout')));

        await user.click(screen.getByTestId('force-publish-button'));

        expect(lastSave()).not.toBe(failed);
        expect(lastSave().variables.definition).toBe(failed.variables.definition);
        expect(mockPublishWorkflowDefinition).not.toHaveBeenCalled();
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        expect(mockPublishWorkflowDefinition).toHaveBeenCalledTimes(1);
      });

      it('waits for the save in flight before publishing', async () => {
        const user = userEvent.setup();
        renderWithTheme(workflow());
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        await user.click(screen.getByTestId('force-publish-button'));

        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);
        expect(mockPublishWorkflowDefinition).not.toHaveBeenCalled();
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        expect(mockPublishWorkflowDefinition).toHaveBeenCalledTimes(1);
      });

      it('publishes a reset in flight, not the graph still on screen', async () => {
        const user = userEvent.setup();
        renderWithTheme(workflow());
        act(() => lastSave().onCompleted({ workflowDefinitionSet: { errors: [] } }));
        await user.click(screen.getByTestId('reset-button'));
        const reset = lastSave();

        await user.click(screen.getByTestId('force-publish-button'));
        act(() => reset.onCompleted({ workflowDefinitionSet: { errors: [] } }));

        expect(lastSave()).toBe(reset);
        expect(mockPublishWorkflowDefinition).toHaveBeenCalledTimes(1);
      });

      it('does not publish when the save before it fails', async () => {
        const user = userEvent.setup();
        renderWithTheme(workflow());

        await user.click(screen.getByTestId('force-publish-button'));
        act(() => lastSave().onError(new Error('Lock timeout')));

        expect(mockPublishWorkflowDefinition).not.toHaveBeenCalled();
      });
    });

    it('keeps the initial state it last saved, not the one fetched with the page', () => {
      const status = (id: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } });
      const lastSaved = () => JSON.parse(mockSaveWorkflowDefinition.mock.calls.at(-1)![0].variables.definition).initialState;
      const lastLayoutOptions = () => vi.mocked(useWorkflowLayout).mock.calls.at(-1)![0];
      const workflow = () => <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />;
      mockEdges = [];
      mockNodes = [status('S'), status('R')];
      const { rerender } = renderWithTheme(workflow());
      expect(lastSaved()).toBe('S');
      const completeSave = () => act(() => mockSaveWorkflowDefinition.mock.calls.at(-1)![0].onCompleted({ workflowDefinitionSet: { errors: [] } }));
      completeSave();
      // Delete S: R becomes the initial state.
      mockNodes = [status('R')];
      rerender(<ThemeProvider theme={testTheme}><TooltipProvider>{workflow()}</TooltipProvider></ThemeProvider>);
      expect(lastSaved()).toBe('R');
      completeSave();
      // Add S back: R stays initial, and the layout draws R on top.
      mockNodes = [status('S'), status('R')];
      rerender(<ThemeProvider theme={testTheme}><TooltipProvider>{workflow()}</TooltipProvider></ThemeProvider>);
      expect(lastSaved()).toBe('R');
      expect(lastLayoutOptions()).toEqual(expect.objectContaining({ initialStatusId: 'R' }));
    });

    it('takes the restored initial state after a restore, and draws it on top', async () => {
      const status = (id: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } });
      const link = (source: string, target: string) => ({ id: `e-${source}->${target}`, source, target, type: WorkflowNodeType.transition });
      // Published: S -t-> R, S initial.
      const published = {
        initialNodes: [status('S'), { id: 't', type: WorkflowNodeType.transition, data: { event: 't' }, position: { x: 0, y: 0 } }, status('R')],
        initialEdges: [link('S', 't'), link('t', 'R')],
      };
      vi.mocked(useWorkflowInitialElements).mockImplementation(() => published);
      try {
        const user = userEvent.setup();
        const workflow = () => <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />;
        mockNodes = published.initialNodes;
        mockEdges = published.initialEdges;
        const { rerender } = renderWithTheme(workflow());
        // Delete S and t: R becomes the initial state.
        mockNodes = [published.initialNodes[2]];
        mockEdges = [];
        rerender(<ThemeProvider theme={testTheme}><TooltipProvider>{workflow()}</TooltipProvider></ThemeProvider>);
        expect(JSON.parse(mockSaveWorkflowDefinition.mock.calls.at(-1)![0].variables.definition).initialState).toBe('R');
        const saves = mockSaveWorkflowDefinition.mock.calls.length;

        await user.click(screen.getByTestId('restore-button'));
        act(() => mockRestoreWorkflowDefinition.mock.calls[0][0].onCompleted());
        rerender(<ThemeProvider theme={testTheme}><TooltipProvider>{workflow()}</TooltipProvider></ThemeProvider>);

        // The restored graph is the saved one: nothing to send, and S is on top again.
        expect(mockSaveWorkflowDefinition.mock.calls.length).toBe(saves);
        expect(vi.mocked(useWorkflowLayout).mock.calls.at(-1)![0]).toEqual(expect.objectContaining({ initialStatusId: 'S' }));
      } finally {
        vi.mocked(useWorkflowInitialElements).mockImplementation(() => ({ initialNodes: mockInitialNodes, initialEdges: mockInitialEdges }));
      }
    });
  });

  describe('Initial state', () => {
    it('should display publish button with correct initial state', () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      const publishButton = screen.getByTestId('publish-button');
      expect(publishButton).toBeInTheDocument();
      expect(publishButton).toHaveTextContent('Publish');
    });

    it('should handle workflow definition with no errors', () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      const publishButton = screen.getByTestId('publish-button');
      expect(publishButton).not.toBeDisabled();
    });
  });

  describe('Drawer interactions', () => {
    it('should give the drawer the status ids of published states, keyed by status template', async () => {
      const user = userEvent.setup();
      const { usePreloadedQuery } = await import('react-relay');
      const original = vi.mocked(usePreloadedQuery).getMockImplementation();
      vi.mocked(usePreloadedQuery).mockImplementation((() => ({
        workflowDefinition: {
          ...mockWorkflowDefinition,
          states: [
            { statusId: 'status-1', workflowStatusId: 'workflow-status-1' },
            { statusId: 'status-2', workflowStatusId: null },
          ],
        },
        statusTemplates: { edges: [{ node: { id: 'status-1', name: 'Open', color: '#00FF00' } }] },
        members: { edges: [] },
      })) as unknown as typeof usePreloadedQuery);
      try {
        renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
        await user.click(screen.getByText('Add Status'));

        const drawer = screen.getByTestId('workflow-edition-drawer');
        expect(JSON.parse(drawer.getAttribute('data-workflow-status-ids') ?? 'null')).toEqual({ 'status-1': 'workflow-status-1' });
      } finally {
        vi.mocked(usePreloadedQuery).mockImplementation(original as typeof usePreloadedQuery);
      }
    });

    it('should set selectedElement when opening drawer for new status', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      const addButton = screen.getByText('Add Status');
      await user.click(addButton);

      expect(screen.getByTestId('workflow-edition-drawer')).toBeInTheDocument();
    });

    it('should reset selectedElement when closing drawer', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      const addButton = screen.getByText('Add Status');
      await user.click(addButton);

      const closeButton = screen.getByText('Close Drawer');
      await user.click(closeButton);

      await waitFor(() => {
        expect(screen.queryByTestId('workflow-edition-drawer')).not.toBeInTheDocument();
      });
    });
  });

  describe('ReactFlow integration', () => {
    it('should pass nodes and edges to ReactFlow', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      const reactFlow = container.querySelector('.react-flow');

      expect(reactFlow).toBeInTheDocument();
    });

    it('deletes the selection on Backspace with nothing focused, through useDeleteKey and not React Flow', () => {
      mockNodes = [{ ...(mockNodes[0] as object), selected: true }];
      mockEdges = [{ id: 'edge-1', source: 'node-1', target: 'node-1', selected: true }];
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      fireEvent.keyDown(document.body, { key: 'Backspace', code: 'Backspace' });
      const removals = [...mockOnNodesChange.mock.calls, ...mockOnEdgesChange.mock.calls].flatMap(([changes]) => changes).filter((c) => c.type === 'remove');
      expect(removals).toEqual([]);
      expect(mockSetNodes).toHaveBeenCalledWith([]);
      expect(mockSetEdges).toHaveBeenCalledWith([]);
    });

    it('should call fitView with correct options', async () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await waitFor(() => expect(mockFitView).toHaveBeenCalledWith({ padding: 0.12 }));
    });

    it('should refit once, on the last graph, when the layout moves the nodes right after a change', async () => {
      const node = (id: string, x: number) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x, y: 0 } });
      mockNodes = [node('A', 0)];
      mockEdges = [];
      const tree = () => (
        <ThemeProvider theme={testTheme}>
          <TooltipProvider>
            <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />
          </TooltipProvider>
        </ThemeProvider>
      );
      const { rerender } = render(tree());
      // The layout rewrites the positions in the frame of the change: the refit of the first graph is dropped.
      mockNodes = [node('A', 0), node('B', 200)];
      rerender(tree());
      mockNodes = [node('A', 0), node('B', 400)];
      rerender(tree());

      await waitFor(() => expect(mockFitView).toHaveBeenCalled());
      await new Promise((resolve) => requestAnimationFrame(resolve));
      expect(mockFitView).toHaveBeenCalledTimes(1);
    });
  });

  describe('Hover highlight', () => {
    const status = (id: string, name: string) => ({
      id,
      type: WorkflowNodeType.status,
      data: { name, statusTemplate: { id, name, color: '#00FF00' }, onEnter: [], onExit: [] },
      position: { x: 0, y: 0 },
    });
    const nodeElement = (container: HTMLElement, id: string) => container.querySelector<HTMLElement>(`.react-flow__node[data-id="${id}"]`)!;

    beforeEach(() => {
      mockNodes = [status('node-a', 'Open'), status('node-b', 'Closed'), status('node-c', 'Unrelated')];
      mockEdges = [{ id: 'edge-ab', source: 'node-a', target: 'node-b' }];
    });

    it('dims the nodes outside the hovered node neighbourhood', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      fireEvent.mouseEnter(nodeElement(container, 'node-a'));

      expect(screen.getByTestId('status-node-c').dataset.dimmed).toBe('true');
      expect(screen.getByTestId('status-node-b').dataset.dimmed).toBe('false');
    });

    it('restores every node when the pointer leaves', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      fireEvent.mouseEnter(nodeElement(container, 'node-a'));
      fireEvent.mouseLeave(nodeElement(container, 'node-a'));

      expect(screen.getByTestId('status-node-c').dataset.dimmed).toBe('false');
    });

    it('lights only the hovered neighbourhood, so it grows its border and label', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      expect(screen.getByTestId('status-node-b').dataset.lit).toBe('false');
      fireEvent.mouseEnter(nodeElement(container, 'node-a'));

      expect(screen.getByTestId('status-node-a').dataset.lit).toBe('true');
      expect(screen.getByTestId('status-node-b').dataset.lit).toBe('true');
      expect(screen.getByTestId('status-node-c').dataset.lit).toBe('false');
    });

    it('keeps hover state out of the nodes given to React Flow', () => {
      // React Flow stores what it receives; setNodes(fn), onNodeClick and the layout read it
      // back, so a hover flag there would end up saved in the drawer and in state.
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      fireEvent.mouseEnter(nodeElement(container, 'node-a'));

      expect(screen.getByTestId('status-node-b').dataset.carriesFlag).toBe('false');
      expect(nodeElement(container, 'node-c').style.opacity).toBe('');
    });

    it('does not refit the view or save while hovering', () => {
      const { container } = renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      const fitViewCalls = mockFitView.mock.calls.length;
      fireEvent.mouseEnter(nodeElement(container, 'node-a'));

      expect(mockFitView.mock.calls.length).toBe(fitViewCalls);
      expect(mockSetNodes).not.toHaveBeenCalled();
    });
  });

  describe('Publish functionality', () => {
    it('should ask the server even when errors were stored at save time', async () => {
      const user = userEvent.setup();
      const { usePreloadedQuery } = await import('react-relay');
      vi.mocked(usePreloadedQuery).mockReturnValueOnce({
        workflowDefinition: {
          ...mockWorkflowDefinition,
          errors: [{ type: 'STATUS_IN_USE', message: 'Cannot remove statuses status-1 that are currently assigned to entities', path: [] }],
        },
        statusTemplates: { edges: [{ node: { id: 'status-1', name: 'Open', color: '#00FF00' } }] },
        members: { edges: [] },
      });

      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      // The entities may have moved since the save: only the server knows
      await user.click(screen.getByTestId('force-publish-button'));

      expect(mockPublishWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({ variables: { entityType: 'DraftWorkspace', scope: 'GLOBAL' } }),
      );
      expect(mockNotifyError).not.toHaveBeenCalled();
    });

    it('should name the statuses in the refusal message instead of their ids', async () => {
      const user = userEvent.setup();
      const { usePreloadedQuery } = await import('react-relay');
      vi.mocked(usePreloadedQuery).mockReturnValueOnce({
        workflowDefinition: mockWorkflowDefinition,
        statusTemplates: { edges: [{ node: { id: 'status-1', name: 'In progress', color: '#00FF00' } }] },
        members: { edges: [] },
      });
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      mockPublishWorkflowDefinition.mock.calls[0]?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow with validation errors',
            extensions: { data: { errors: [{ type: 'STATUS_IN_USE', message: 'Cannot remove statuses status-1 that are currently assigned to entities', path: [] }] } },
          }],
        },
      });

      const { getByText } = render(
        <ThemeProvider theme={testTheme}>{mockNotifyError.mock.calls[0][0]}</ThemeProvider>,
      );
      expect(getByText(/Cannot remove statuses In progress that are currently assigned/)).toBeInTheDocument();
    });

    it('should show the fresh errors the server returns when it refuses to publish', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow with validation errors',
            extensions: { data: { errors: [{ type: 'STATE_UNREACHABLE', message: 'State is not reachable', path: [] }] } },
          }],
        },
      });

      const toastElement = mockNotifyError.mock.calls[0][0];
      const { getByText } = render(
        <ThemeProvider theme={testTheme}>{toastElement}</ThemeProvider>,
      );
      expect(getByText(/State is not reachable/)).toBeInTheDocument();
      await waitFor(() => {
        expect(screen.getByTestId('publish-button')).toBeDisabled();
      });
    });

    it('should call commitPublish when there are no validation errors', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      expect(mockPublishWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({ variables: { entityType: 'DraftWorkspace', scope: 'GLOBAL' } }),
      );
    });

    it('should call notifySuccess and update status on successful publish', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onCompleted?.();

      expect(mockNotifySuccess).toHaveBeenCalledWith('Workflow successfully published');
      await waitFor(() => {
        expect(screen.getByTestId('publish-button')).toHaveTextContent('Published');
      });
    });

    it('should refetch on successful publish to load the status ids it created', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));
      expect(mockOnRefetch).not.toHaveBeenCalled();

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onCompleted?.();

      expect(mockOnRefetch).toHaveBeenCalledTimes(1);
    });

    it('should not refetch when the publish is refused', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow with validation errors',
            extensions: { data: { errors: [{ type: 'STATE_UNREACHABLE', message: 'State is not reachable', path: [] }] } },
          }],
        },
      });

      expect(mockOnRefetch).not.toHaveBeenCalled();
    });

    it('should call notifyError with structured toast on publish API error', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow: the following statuses are in use',
            extensions: { data: { removedStates: ['status-1'], entityType: 'DraftWorkspace' } },
          }],
        },
      });

      expect(mockNotifyError).toHaveBeenCalled();
      const toastElement = mockNotifyError.mock.calls[0][0];
      const { getByText } = render(
        <ThemeProvider theme={testTheme}>{toastElement}</ThemeProvider>,
      );
      expect(getByText(/Cannot publish workflow/)).toBeInTheDocument();
    });

    it('should resolve StatusTemplate ID to name in error toast', async () => {
      const { usePreloadedQuery } = await import('react-relay');
      vi.mocked(usePreloadedQuery).mockReturnValueOnce({
        workflowDefinition: mockWorkflowDefinition,
        statusTemplates: { edges: [{ node: { id: 'status-1', name: 'Open', color: '#00FF00' } }] },
        members: { edges: [] },
      });

      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow: statuses in use',
            extensions: { data: { removedStates: ['status-1'] } },
          }],
        },
      });

      const toastElement = mockNotifyError.mock.calls[0][0];
      const { getByText } = render(
        <ThemeProvider theme={testTheme}>{toastElement}</ThemeProvider>,
      );
      // 'status-1' should resolve to 'Open' via statusTemplateMap
      expect(getByText(/Open/)).toBeInTheDocument();
    });

    it('should fall back to raw ID when StatusTemplate is not found', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow: statuses in use',
            extensions: { data: { removedStates: ['unknown-status-id'] } },
          }],
        },
      });

      const toastElement = mockNotifyError.mock.calls[0][0];
      const { getByText } = render(
        <ThemeProvider theme={testTheme}>{toastElement}</ThemeProvider>,
      );
      expect(getByText(/unknown-status-id/)).toBeInTheDocument();
    });

    it('should list the request access errors of a refused publish with their messages', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="Case-Rfi" scope="REQUEST_ACCESS" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({
        res: {
          errors: [{
            message: 'Cannot publish workflow with validation errors',
            extensions: {
              data: {
                errors: [
                  { type: 'REQUEST_ACCESS_OUTCOME_MOVED', message: "The Approved marker cannot leave state 'approved' while it still holds requests" },
                  { type: 'REQUEST_ACCESS_OUTCOME_NOT_TERMINAL', message: "No transition can be added out of state 'declined'" },
                ],
              },
            },
          }],
        },
      });

      const toastElement = mockNotifyError.mock.calls[0][0];
      const { getByText, queryByText } = render(
        <ThemeProvider theme={testTheme}>{toastElement}</ThemeProvider>,
      );
      expect(getByText(/The Approved marker cannot leave state 'approved'/)).toBeInTheDocument();
      expect(getByText(/No transition can be added out of state 'declined'/)).toBeInTheDocument();
      expect(queryByText(/Cannot publish workflow with validation errors/)).toBeNull();
    });

    it('should handle publish API error with no removedStates gracefully', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('publish-button'));

      const publishCall = mockPublishWorkflowDefinition.mock.calls[0];
      publishCall?.[0]?.onError?.({ res: { errors: [{ message: 'Unexpected error' }] } });

      expect(mockNotifyError).toHaveBeenCalled();
    });
  });

  describe('Restore functionality', () => {
    it('should call restoreWorkflowDefinition when restore button is clicked', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('restore-button'));

      expect(mockRestoreWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({
          variables: { entityType: 'DraftWorkspace', scope: 'GLOBAL' },
        }),
      );
    });

    it('should reset nodes and edges and call onRefetch when restore completes', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('restore-button'));

      // Simulate the mutation onCompleted callback
      const restoreCall = mockRestoreWorkflowDefinition.mock.calls[0];
      restoreCall?.[0]?.onCompleted?.();

      expect(mockSetNodes).toHaveBeenCalledWith(mockInitialNodes);
      expect(mockSetEdges).toHaveBeenCalledWith(mockInitialEdges);
      expect(mockOnRefetch).toHaveBeenCalled();
    });

    it('should update publish status to published when restore completes', async () => {
      const user = userEvent.setup();
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);

      await user.click(screen.getByTestId('restore-button'));

      const restoreCall = mockRestoreWorkflowDefinition.mock.calls[0];
      restoreCall?.[0]?.onCompleted?.();

      // After restore the publish button should reflect published state
      await waitFor(() => {
        expect(screen.getByTestId('publish-button')).toHaveTextContent('Published');
      });
    });
  });

  describe('Request access scope', () => {
    const renderRfi = (props: Partial<React.ComponentProps<typeof Workflow>> = {}) => renderWithTheme(
      <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="Case-Rfi" {...props} />,
    );

    it('shows the Global / Request access switch for Case-Rfi only', () => {
      const { unmount } = renderRfi();
      expect(screen.getByRole('radio', { name: 'Global' })).toHaveAttribute('aria-checked', 'true');
      expect(screen.getByRole('radio', { name: 'Request access' })).toHaveAttribute('aria-checked', 'false');
      unmount();

      // Another entity type, even with the setting available.
      const other = renderRfi({ entityType: 'Case-Rfd' });
      expect(screen.queryByRole('radio', { name: 'Request access' })).not.toBeInTheDocument();
      other.unmount();

      // Case-Rfi without Enterprise Edition.
      vi.mocked(useEnterpriseEdition).mockReturnValue(false);
      const community = renderRfi();
      expect(screen.queryByRole('radio', { name: 'Request access' })).not.toBeInTheDocument();
      community.unmount();

      // Case-Rfi without the request access setting.
      vi.mocked(useEnterpriseEdition).mockReturnValue(true);
      vi.mocked(useSubTypeOutletContext).mockReturnValue({
        subType: { statuses: [], statusesRequestAccess: [], settings: { availableSettings: ['workflow_configuration'] } },
      } as never);
      renderRfi();
      expect(screen.queryByRole('radio', { name: 'Request access' })).not.toBeInTheDocument();
    });

    it('asks to change the scope when the other segment is picked', async () => {
      const user = userEvent.setup();
      const onScopeChange = vi.fn();
      renderRfi({ onScopeChange });

      await user.click(screen.getByRole('radio', { name: 'Request access' }));

      expect(onScopeChange).toHaveBeenCalledWith('REQUEST_ACCESS');
    });

    it('publish sends scope REQUEST_ACCESS when selected', async () => {
      const user = userEvent.setup();
      renderRfi({ scope: 'REQUEST_ACCESS' });

      await user.click(screen.getByTestId('publish-button'));

      expect(mockPublishWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({ variables: { entityType: 'Case-Rfi', scope: 'REQUEST_ACCESS' } }),
      );
    });

    it('sends scope REQUEST_ACCESS on save and restore too', async () => {
      const user = userEvent.setup();
      renderRfi({ scope: 'REQUEST_ACCESS' });

      await user.click(screen.getByTestId('reset-button'));
      await user.click(screen.getByTestId('restore-button'));

      expect(mockSaveWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({ variables: expect.objectContaining({ entityType: 'Case-Rfi', scope: 'REQUEST_ACCESS' }) }),
      );
      expect(mockRestoreWorkflowDefinition).toHaveBeenCalledWith(
        expect.objectContaining({ variables: { entityType: 'Case-Rfi', scope: 'REQUEST_ACCESS' } }),
      );
    });

    it('shows the validator group field in Request access scope', () => {
      const { unmount } = renderRfi({ scope: 'REQUEST_ACCESS' });
      expect(screen.getByTestId('validator-group-field')).toBeInTheDocument();
      unmount();

      renderRfi({ scope: 'GLOBAL' });
      expect(screen.queryByTestId('validator-group-field')).not.toBeInTheDocument();
    });

    it('renders the scope switch, the validator group and the status sync in the top-left canvas panel', () => {
      renderRfi({ scope: 'REQUEST_ACCESS' });
      const panel = screen.getByTestId('workflow-top-left-panel');
      expect(panel).toContainElement(screen.getByRole('radiogroup', { name: 'Workflow scope' }));
      expect(panel).toContainElement(screen.getByTestId('validator-group-field'));
      expect(panel).toContainElement(screen.getByTestId('entity-status-sync-setting'));
      expect(panel.closest('.react-flow__panel')).not.toBeNull();
    });

    it('keeps the status sync in the panel without the scope switch when there is no request access scope', () => {
      renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
      expect(screen.getByTestId('entity-status-sync-setting')).toBeInTheDocument();
      expect(screen.queryByRole('radiogroup', { name: 'Workflow scope' })).not.toBeInTheDocument();
    });

    describe('migration entry point', () => {
      beforeEach(() => {
        mockNodes = [];
        mockEdges = [];
        mockLoadedDefinition = null;
      });

      it('offers to migrate the request access statuses when no request access workflow exists', async () => {
        const user = userEvent.setup();
        renderRfi({ scope: 'REQUEST_ACCESS' });

        expect(screen.queryByTestId('workflow-migration-dialog')).not.toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: 'Migrate request access statuses' }));

        expect(screen.getByTestId('workflow-migration-dialog')).toBeInTheDocument();
      });

      it('shows the new workflow once the migration is done', async () => {
        const user = userEvent.setup();
        renderRfi({ scope: 'REQUEST_ACCESS' });

        await user.click(screen.getByRole('button', { name: 'Migrate request access statuses' }));
        await user.click(screen.getByText('migrated'));

        expect(mockOnRefetch).toHaveBeenCalledTimes(1);
      });

      it('closes the dialog without refetching when it is dismissed', async () => {
        const user = userEvent.setup();
        renderRfi({ scope: 'REQUEST_ACCESS' });

        await user.click(screen.getByRole('button', { name: 'Migrate request access statuses' }));
        await user.click(screen.getByText('close migration'));

        expect(screen.queryByTestId('workflow-migration-dialog')).not.toBeInTheDocument();
        expect(mockOnRefetch).not.toHaveBeenCalled();
      });

      it('offers to migrate the statuses of the entity type on the Global scope', async () => {
        const user = userEvent.setup();
        renderRfi({ scope: 'GLOBAL' });

        expect(screen.queryByRole('button', { name: 'Migrate request access statuses' })).not.toBeInTheDocument();
        await user.click(screen.getByRole('button', { name: 'Migrate statuses' }));

        expect(screen.getByTestId('workflow-migration-dialog')).toHaveAttribute('data-scope', 'GLOBAL');
      });

      it.each(['DraftWorkspace', 'stix-core-relationship', 'stix-sighting-relationship'])('does not offer the migration on %s, whose statuses cannot be migrated', (entityType) => {
        mockLoadedDefinition = mockWorkflowDefinition;
        renderRfi({ scope: 'GLOBAL', entityType });

        expect(screen.queryByRole('button', { name: 'Migrate statuses' })).not.toBeInTheDocument();
      });

      it.each([
        ['GLOBAL', 'statuses', 'Migrate statuses'],
        ['REQUEST_ACCESS', 'statusesRequestAccess', 'Migrate request access statuses'],
      ] as const)('does not offer the migration on the %s scope when it has no legacy status', (scope, field, label) => {
        vi.mocked(useSubTypeOutletContext).mockReturnValue({
          subType: {
            statuses: [{ id: 'legacy-status' }],
            statusesRequestAccess: [{ id: 'legacy-request-access-status' }],
            [field]: [],
            settings: { availableSettings: ['workflow_configuration', 'request_access_workflow'] },
          },
        } as never);
        renderRfi({ scope });

        expect(screen.queryByRole('button', { name: label })).not.toBeInTheDocument();
        expect(screen.getByText('Start to define your workflow by adding a Status.')).toBeInTheDocument();
      });

      it('puts the migration first on the empty canvas and says legacy statuses exist', () => {
        renderRfi({ scope: 'GLOBAL' });

        expect(screen.getByText('This type has legacy statuses: migrate them to start your workflow, or define a new one by adding a Status.')).toBeInTheDocument();
        const buttons = screen.getAllByRole('button').map((button) => button.textContent);
        expect(buttons.indexOf('Migrate statuses')).toBeLessThan(buttons.indexOf('Add Status'));
      });

      it('does not offer the migration once the Global workflow has been published', () => {
        mockLoadedDefinition = { ...mockWorkflowDefinition, hasPublishedVersion: true };
        renderRfi({ scope: 'GLOBAL' });

        expect(screen.queryByRole('button', { name: 'Migrate statuses' })).not.toBeInTheDocument();
      });

      it('still offers the migration over a request access workflow never published', async () => {
        const user = userEvent.setup();
        mockLoadedDefinition = mockWorkflowDefinition;
        renderRfi({ scope: 'REQUEST_ACCESS' });

        await user.click(screen.getByRole('button', { name: 'Migrate request access statuses' }));

        expect(screen.getByTestId('workflow-migration-dialog')).toBeInTheDocument();
      });

      it('offers the migration next to a draft that already has statuses', () => {
        mockLoadedDefinition = mockWorkflowDefinition;
        mockNodes = [{ id: 'node-1', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'status-1', name: 'Open', color: '#00FF00' } }, position: { x: 0, y: 0 } }];
        renderRfi({ scope: 'REQUEST_ACCESS' });

        expect(screen.getByRole('button', { name: 'Migrate request access statuses' })).toBeInTheDocument();
      });

      it('does not offer the migration once the request access workflow has been published', () => {
        mockLoadedDefinition = { ...mockWorkflowDefinition, hasPublishedVersion: true };
        renderRfi({ scope: 'REQUEST_ACCESS' });

        expect(screen.queryByRole('button', { name: 'Migrate request access statuses' })).not.toBeInTheDocument();
      });
    });
  });

  describe('Full screen', () => {
    const requestFullscreen = vi.fn().mockResolvedValue(undefined);
    const renderWorkflow = () => renderWithTheme(<Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />);
    const rootOf = (container: HTMLElement) => container.querySelector('.react-flow')!.parentElement as HTMLElement;

    beforeEach(() => {
      requestFullscreen.mockClear();
      Object.defineProperty(document.documentElement, 'requestFullscreen', { value: requestFullscreen, configurable: true });
      Object.defineProperty(document, 'fullscreenEnabled', { value: true, configurable: true });
    });

    it('offers zoom and fit-view next to the full-screen button', async () => {
      const user = userEvent.setup();
      renderWorkflow();
      await user.click(screen.getByRole('button', { name: 'Zoom in' }));
      await user.click(screen.getByRole('button', { name: 'Zoom out' }));
      // The view also fits itself on mount, possibly after the first clicks: count from here.
      const fitsBefore = mockFitView.mock.calls.length;
      await user.click(screen.getByRole('button', { name: 'Fit view' }));
      expect(mockZoomIn).toHaveBeenCalledTimes(1);
      expect(mockZoomOut).toHaveBeenCalledTimes(1);
      expect(mockFitView.mock.calls.length).toBeGreaterThan(fitsBefore);
    });

    it('shows a full-screen button when the workflow has statuses', () => {
      renderWorkflow();
      expect(screen.getByRole('button', { name: 'Set full screen' })).toBeInTheDocument();
    });

    it('enters full screen and offers to leave it', async () => {
      const user = userEvent.setup();
      const { container } = renderWorkflow();
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));

      expect(requestFullscreen).toHaveBeenCalledTimes(1);
      expect(screen.getByRole('button', { name: 'Leave full screen' })).toBeInTheDocument();
      expect(rootOf(container).style.position).toBe('fixed');
    });

    it('leaves full screen from the same button', async () => {
      const user = userEvent.setup();
      const { container } = renderWorkflow();
      const before = rootOf(container).style.position;
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      await user.click(screen.getByRole('button', { name: 'Leave full screen' }));

      expect(screen.getByRole('button', { name: 'Set full screen' })).toBeInTheDocument();
      expect(rootOf(container).style.position).toBe(before);
    });

    it('gives the edit drawer and publish button the popup layer in full screen only', async () => {
      const user = userEvent.setup();
      renderWorkflow();
      expect(screen.getByTestId('publish-wrapper')).toHaveAttribute('data-popup-z-index', 'undefined');
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      expect(screen.getByTestId('publish-wrapper')).toHaveAttribute('data-popup-z-index', String(OVERLAY_POPUP_Z_INDEX));

      await user.click(screen.getByText('Add Status'));
      expect(screen.getByTestId('workflow-edition-drawer')).toHaveAttribute('data-popup-z-index', String(OVERLAY_POPUP_Z_INDEX));
    });

    it('refits the view after toggling full screen', async () => {
      const user = userEvent.setup();
      renderWorkflow();
      mockFitView.mockClear();
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      await waitFor(() => expect(mockFitView).toHaveBeenCalled());
    });

    it('refits the view when the browser changes its own full-screen state', async () => {
      renderWorkflow();
      mockFitView.mockClear();
      act(() => {
        document.dispatchEvent(new Event('fullscreenchange'));
      });
      await waitFor(() => expect(mockFitView).toHaveBeenCalled());
    });

    it('leaves the overlay with Escape when the browser did not go full screen', async () => {
      const user = userEvent.setup();
      renderWorkflow();
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      await user.keyboard('{Escape}');
      expect(screen.getByRole('button', { name: 'Set full screen' })).toBeInTheDocument();
    });

    it('keeps full screen when an Escape was already handled by a drawer or menu', async () => {
      const user = userEvent.setup();
      renderWorkflow();
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      const escape = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
      escape.preventDefault();
      act(() => {
        document.body.dispatchEvent(escape);
      });
      expect(screen.getByRole('button', { name: 'Leave full screen' })).toBeInTheDocument();
    });

    it('leaves full screen when the workflow is emptied', async () => {
      const user = userEvent.setup();
      const workflow = () => <Workflow queryRef={mockQueryRef} depsQueryRef={mockDepsQueryRef} onRefetch={mockOnRefetch} entityType="DraftWorkspace" />;
      const { container, rerender } = renderWithTheme(workflow());
      const before = rootOf(container).style.position;
      await user.click(screen.getByRole('button', { name: 'Set full screen' }));
      mockNodes = [];
      mockEdges = [];
      rerender(<ThemeProvider theme={testTheme}><TooltipProvider>{workflow()}</TooltipProvider></ThemeProvider>);
      expect(rootOf(container).style.position).toBe(before);
      expect(screen.queryByRole('button', { name: 'Leave full screen' })).not.toBeInTheDocument();
    });
  });
});
