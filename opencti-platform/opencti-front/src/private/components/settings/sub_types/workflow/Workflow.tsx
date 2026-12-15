import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, { Edge, EdgeMouseHandler, Node, NodeMouseHandler, Panel, useEdgesState, useNodesState, useReactFlow } from 'reactflow';
import 'reactflow/dist/style.css';
import WorkflowEditionDrawer from './WorkflowEditionDrawer';
import useWorkflowLayout, { LayoutOptions } from './hooks/useWorkflowLayout';
import nodeTypes from './NodeTypes';
import edgeTypes from './EdgeTypes';
import Button from '@common/button/Button';
import { Box, Typography } from '@mui/material';
import { getInitialState, NEW_STATUS_NAME, NON_MIGRATABLE_ENTITY_TYPES, REQUEST_ACCESS_ENTITY_TYPE, transformToWorkflowDefinition, WorkflowNodeType } from './utils';
import { graphql, PreloadedQuery, usePreloadedQuery, useMutation } from 'react-relay';
import { workflowDependenciesQuery, workflowQuery, WorkflowScope } from '../SubTypeWorkflow';
import { SubTypeWorkflowQuery, SubTypeWorkflowQuery$data } from '../__generated__/SubTypeWorkflowQuery.graphql';
import { SubTypeWorkflowDependenciesQuery } from '../__generated__/SubTypeWorkflowDependenciesQuery.graphql';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { useFormatter } from '../../../../../components/i18n';
import { WorkflowDefinitionMutation } from './__generated__/WorkflowDefinitionMutation.graphql';
import { WorkflowPublishMutation } from './__generated__/WorkflowPublishMutation.graphql';
import { WorkflowRestorePublishedMutation } from './__generated__/WorkflowRestorePublishedMutation.graphql';
import { useWorkflowInitialElements, convertEdgesToObject } from './hooks/useWorkflowInitialElements';
import { usePlaceholdersSync } from './hooks/usePlaceholdersSync';
import { useStatusConnection } from './hooks/useStatusConnection';
import { getHoverHighlight, HoverHighlightContext } from './hoverHighlight';
import useDeleteConnection from './hooks/useDeleteConnection';
import useDeleteKey from './hooks/useDeleteKey';
import { WorkflowEdgeActionsContext, type EdgeRef } from './EdgeTypes/WorkflowEdgeActionsContext';
import { useTheme, type Theme as MuiTheme } from '@mui/material/styles';
import type { Theme } from '../../../../../components/Theme';
import PublishButton from './PublishButton';
import RestoreConfirmDialog from './RestoreConfirmDialog';
import WorkflowScopeSwitch from './WorkflowScopeSwitch';
import RequestAccessValidatorGroup from './RequestAccessValidatorGroup';
import EntityStatusSyncSetting from '../global_workflow_request_access/EntityStatusSyncSetting';
import WorkflowMigrationDialog from './WorkflowMigrationDialog';
import WorkflowConfigPresetActions, { WorkflowConfigPresetImportDialog } from './WorkflowConfigPresetActions';
import { useSubTypeOutletContext } from '../SubTypeOutletContext';
import useEnterpriseEdition from '../../../../../utils/hooks/useEnterpriseEdition';
import { MESSAGING$ } from '../../../../../relay/environment';
import { Icon, IconButton, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import useGraphFullscreen from '../../../../../components/graph/utils/useGraphFullscreen';

export interface WorkflowValidationError {
  type: string;
  message: string;
  path?: Array<{ id: string; entity_type: string }> | null;
}

interface WorkflowValidationErrorsToastContentProps {
  errors: WorkflowValidationError[];
  t_i18n: (key: string) => string;
  statusTemplates?: SubTypeWorkflowQuery$data['statusTemplates'];
}

const WorkflowValidationErrorsToastContent = ({ errors, t_i18n, statusTemplates }: WorkflowValidationErrorsToastContentProps) => {
  const statusTemplateMap = convertEdgesToObject(statusTemplates);
  // The server names removed statuses by template id inside the message: show their names instead
  const withStatusNames = (message: string) => Object.entries(statusTemplateMap).reduce(
    (acc, [id, template]) => (template?.name ? acc.split(id).join(template.name) : acc),
    message,
  );

  const groupedErrors = errors.reduce((acc, error) => {
    if (!acc[error.type]) acc[error.type] = [];
    acc[error.type].push(error);
    return acc;
  }, {} as Record<string, WorkflowValidationError[]>);

  return (
    <Box>
      <Typography variant="body2" sx={{ fontWeight: 'bold', mb: 0.5 }}>
        {t_i18n('Workflow validation errors')} ({errors.length})
      </Typography>
      {Object.entries(groupedErrors).map(([type, typeErrors]) => (
        <Box key={type} sx={{ mt: 0.5 }}>
          <Typography variant="caption" sx={{ fontWeight: 'bold', textTransform: 'capitalize' }}>
            {type.replace(/_/g, ' ')}
          </Typography>
          {typeErrors.map((error, index) => (
            <Typography key={index} variant="caption" component="div" sx={{ ml: 1 }}>
              • {withStatusNames(error.message)}
              {error.path && error.path.length > 0 && (
                <Typography variant="caption" component="span" sx={{ ml: 0.5, fontStyle: 'italic' }}>
                  ({error.path.map((ref) => {
                    if (ref.entity_type === 'StatusTemplate') {
                      return statusTemplateMap[ref.id]?.name ?? ref.id;
                    }
                    return `${ref.entity_type} ${ref.id}`;
                  }).join(', ')})
                </Typography>
              )}
            </Typography>
          ))}
        </Box>
      ))}
    </Box>
  );
};

const workflowDefinitionSetMutation = graphql`
  mutation WorkflowDefinitionMutation($entityType: String!, $definition: String!, $scope: StatusScope) {
    workflowDefinitionSet(entityType: $entityType, definition: $definition, scope: $scope) {
      id
      published
      errors {
        type
        message
        path {
          id
          entity_type
        }
      }
    }
  }
`;

const workflowDefinitionPublishMutation = graphql`
  mutation WorkflowPublishMutation($entityType: String!, $scope: StatusScope) {
    workflowDefinitionPublish(entityType: $entityType, scope: $scope) {
      id
      workflow_id
      published
    }
  }
`;

const workflowDefinitionRestorePublishedMutation = graphql`
  mutation WorkflowRestorePublishedMutation($entityType: String!, $scope: StatusScope) {
    workflowDefinitionRestorePublished(entityType: $entityType, scope: $scope) {
      id
      published
      errors {
        type
        message
        path {
          id
          entity_type
        }
      }
    }
  }
`;

const defaultViewport = { x: 0, y: 0, zoom: 1.5 };
const proOptions = { account: 'paid-pro', hideAttribution: true };
// fitView knows nothing of the top-left panel: room is left on every side so the initial node never ends up under it
const fitViewOptions = { padding: 0.12 };

const emptyElement = {
  id: NEW_STATUS_NAME,
  type: WorkflowNodeType.placeholder,
  data: {},
  position: { x: 0, y: 0 },
};

const Workflow = ({
  queryRef,
  depsQueryRef,
  onRefetch,
  entityType,
  scope = 'GLOBAL',
  onScopeChange,
}: {
  queryRef: PreloadedQuery<SubTypeWorkflowQuery>;
  depsQueryRef: PreloadedQuery<SubTypeWorkflowDependenciesQuery>;
  onRefetch: () => void;
  entityType: string;
  scope?: WorkflowScope;
  onScopeChange?: (scope: WorkflowScope) => void;
}) => {
  const { t_i18n } = useFormatter();
  const isEnterpriseEdition = useEnterpriseEdition();
  const { subType } = useSubTypeOutletContext();
  const isRequestAccessScopeAvailable = entityType === REQUEST_ACCESS_ENTITY_TYPE
    && isEnterpriseEdition
    && subType.settings.availableSettings.includes('request_access_workflow');
  const theme = useTheme<Theme>();
  const { fitView, getNode } = useReactFlow();
  const rootRef = useRef<HTMLDivElement>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  // The application theme sets every palette entry; its declared type keeps them optional.
  const overlayBackground = (theme as unknown as MuiTheme).palette.background.default;
  const { toggle: toggleFullscreen, exit: exitFullscreen } = useGraphFullscreen(rootRef, isFullscreen, setIsFullscreen, overlayBackground);
  // Without the browser full screen (refused or unavailable), the overlay is left with Escape too.
  // The drawers, dialogs and menus close first: they stop the key or mark it handled.
  useEffect(() => {
    if (!isFullscreen) return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented && !document.fullscreenElement) exitFullscreen();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isFullscreen, exitFullscreen]);
  // The canvas follows its container: refit once the new size is applied (not on the first render, ReactFlow fits itself)
  const isFirstFullscreenRenderRef = useRef(true);
  useEffect(() => {
    if (isFirstFullscreenRenderRef.current) {
      isFirstFullscreenRenderRef.current = false;
      return undefined;
    }
    const frame = requestAnimationFrame(() => fitView(fitViewOptions));
    return () => cancelAnimationFrame(frame);
  }, [isFullscreen, fitView]);

  const { workflowDefinition, statusTemplates } = usePreloadedQuery<SubTypeWorkflowQuery>(
    workflowQuery,
    queryRef,
  );
  const { members } = usePreloadedQuery<SubTypeWorkflowDependenciesQuery>(
    workflowDependenciesQuery,
    depsQueryRef,
  );

  // Status ids (value of x_opencti_workflow_id) keyed by status template id; only published states have one
  const workflowStatusIds = useMemo(() => {
    const ids: Record<string, string> = {};
    (workflowDefinition?.states ?? []).forEach((state) => {
      if (state.workflowStatusId) ids[state.statusId] = state.workflowStatusId;
    });
    return ids;
  }, [workflowDefinition]);

  // 1. Get initial edges and nodes from workflow definition
  const { initialNodes, initialEdges } = useWorkflowInitialElements(workflowDefinition, statusTemplates, members);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(initialEdges);
  // 2. Sync Placeholders (The effect is now tucked away)
  usePlaceholdersSync(nodes, edges);

  // Store previous schema to avoid unnecessary mutations. It is the schema last queued for saving
  // (a failed save puts back the saved one), or loaded by a mount, refetch or restore, and it holds
  // the saved initial state: the autosave mutation does not return initialState, so
  // workflowDefinition.initialState keeps the value fetched with the page.
  const previousSchemaRef = useRef<string | null>(null);
  // The schema the server holds: confirmed by a save, or loaded by a mount, refetch or restore.
  const savedSchemaRef = useRef<string | null>(null);
  const loadSavedSchema = (schemaString: string) => {
    previousSchemaRef.current = schemaString;
    savedSchemaRef.current = schemaString;
  };
  const savedInitialState = (): string | null | undefined => (previousSchemaRef.current
    ? JSON.parse(previousSchemaRef.current).initialState
    : workflowDefinition?.initialState);
  // The initial state the autosave is about to send, so the layout draws it on top.
  const layoutOptions: LayoutOptions = { spacing: [50, 50], initialStatusId: getInitialState(nodes, edges, savedInitialState()) };

  // 3. Sync layout and recenter graph
  useWorkflowLayout(layoutOptions);

  // The layout moves the nodes after the change that triggered it, so the refit waits for the next
  // frame: refitting in the same commit frames the positions from before the layout, and a status
  // just added can end up outside the view. The layout writes its positions through the editor, which
  // hands them back as a new `nodes`: that change cancels the pending refit and schedules the last one,
  // so the refit that runs frames the laid out graph.
  useEffect(() => {
    const frame = requestAnimationFrame(() => fitView(fitViewOptions));
    return () => cancelAnimationFrame(frame);
  }, [nodes, edges, fitView]);

  // Update workflow definition
  const [saveWorkflowDefinition] = useApiMutation<WorkflowDefinitionMutation>(workflowDefinitionSetMutation);

  // Publish workflow definition
  const [commitPublish] = useMutation<WorkflowPublishMutation>(workflowDefinitionPublishMutation);

  // Restore published workflow definition
  const [restoreWorkflowDefinition] = useApiMutation<WorkflowRestorePublishedMutation>(
    workflowDefinitionRestorePublishedMutation,
  );

  const [workflowDefinitionStatus, setWorkflowDefinitionStatus] = useState<{
    hasUnpublishedChanges: boolean;
    hasPublishedVersion: boolean;
    validationErrors: WorkflowValidationError[];
  }>({
    hasUnpublishedChanges: !(workflowDefinition?.published ?? false),
    hasPublishedVersion: workflowDefinition?.hasPublishedVersion ?? false,
    validationErrors: workflowDefinition?.errors ? [...workflowDefinition.errors as WorkflowValidationError[]] : [],
  });

  // Saves go out one at a time: the server takes them under a lock that serves its waiters in no
  // particular order, so two saves in flight could land in the wrong order. A change made while a
  // save is in flight waits, and only the latest one waiting is sent once that save settles.
  const saveInFlightRef = useRef(false);
  const nextSaveRef = useRef<{ schema: string; onSaved?: () => void } | null>(null);
  // A publish waits until every queued save is done, and is dropped if one fails.
  const publishAfterSavesRef = useRef(false);
  const sendSave = (schema: string, onSaved?: () => void) => {
    saveInFlightRef.current = true;
    const sendNext = () => {
      const next = nextSaveRef.current;
      nextSaveRef.current = null;
      if (next) {
        sendSave(next.schema, next.onSaved);
        return true;
      }
      saveInFlightRef.current = false;
      return false;
    };
    saveWorkflowDefinition({
      variables: { entityType, definition: schema, scope },
      onError: () => {
        if (sendNext()) return;
        // Nothing newer to send: the next editor update resends the change, and a publish waits for it.
        previousSchemaRef.current = savedSchemaRef.current;
        publishAfterSavesRef.current = false;
      },
      onCompleted: (response) => {
        savedSchemaRef.current = schema;
        if (response.workflowDefinitionSet) {
          const { errors } = response.workflowDefinitionSet;
          const validationErrors = (errors ?? [])
            .filter((e) => e !== null && e !== undefined)
            .map((e) => ({
              type: e!.type,
              message: e!.message,
              path: e!.path?.map((p) => ({ id: p.id, entity_type: p.entity_type })),
            }));
          // Stay in draft mode until explicitly published
          setWorkflowDefinitionStatus((prev) => ({ ...prev, hasUnpublishedChanges: true, validationErrors }));
        }
        onSaved?.();
        if (sendNext() || !publishAfterSavesRef.current) return;
        publishAfterSavesRef.current = false;
        publish();
      },
    });
  };
  const queueSave = (schema: string, onSaved?: () => void) => {
    previousSchemaRef.current = schema;
    if (saveInFlightRef.current) {
      nextSaveRef.current = { schema, onSaved };
    } else {
      sendSave(schema, onSaved);
    }
  };

  // 4. When Relay delivers fresh data after a parent refetch (e.g., after restore),
  //    reset the React Flow state to reflect the new workflow definition.
  const isInitialMountRef = useRef(true);
  useEffect(() => {
    if (isInitialMountRef.current) {
      isInitialMountRef.current = false;
      return;
    }
    setNodes(initialNodes);
    setEdges(initialEdges);
    nextSaveRef.current = null;
    loadSavedSchema(JSON.stringify(
      transformToWorkflowDefinition(initialNodes, initialEdges, workflowDefinition),
    ));
    // Sync publish status with the freshly fetched definition (e.g. after restore)
    setWorkflowDefinitionStatus({
      hasUnpublishedChanges: !(workflowDefinition?.published ?? false),
      hasPublishedVersion: workflowDefinition?.hasPublishedVersion ?? false,
      validationErrors: workflowDefinition?.errors
        ? [...workflowDefinition.errors as WorkflowValidationError[]]
        : [],
    });
  }, [initialNodes, initialEdges]);

  // Initialize the previous schema ref on mount to prevent initial mutation
  useEffect(() => {
    if (previousSchemaRef.current === null) {
      const initialSchema = transformToWorkflowDefinition(initialNodes, initialEdges, workflowDefinition);
      loadSavedSchema(JSON.stringify(initialSchema));
    }
  }, []);

  // The schema of the graph on screen
  const editorSchema = () => JSON.stringify(
    transformToWorkflowDefinition(nodes, edges, { ...workflowDefinition, initialState: savedInitialState() }),
  );

  useEffect(() => {
    const schemaString = editorSchema();
    // Only save if schema has actually changed
    if (previousSchemaRef.current === schemaString) {
      return;
    }
    queueSave(schemaString);
  }, [nodes, edges, entityType]);

  // Handle reset action — clears the draft to an empty schema without touching the published version
  const handleReset = () => {
    // Derive the schema from transformToWorkflowDefinition so that the payload and
    // the autosave guard are always aligned: the effect recomputes the same function
    // after setNodes([]) / setEdges([]) and will see an identical string, preventing
    // a spurious follow-up mutation.
    const emptySchemaString = JSON.stringify(transformToWorkflowDefinition([], [], workflowDefinition));
    // The graph stays on screen until the reset is saved: if it fails, the graph is still the saved draft.
    queueSave(emptySchemaString, () => {
      setNodes([]);
      setEdges([]);
    });
  };

  // Handle publish action
  // Always ask the server: the errors stored at save time may no longer hold (e.g. the entities
  // left a removed status since), and publish re-validates the draft against the live data.
  // The server publishes its draft: the graph on screen is saved first, and a failed save cancels the publish.
  const handlePublish = () => {
    // A save in flight already carries the latest change (or a reset the graph has not caught up with yet).
    if (!saveInFlightRef.current) {
      const schemaString = editorSchema();
      if (schemaString !== savedSchemaRef.current) {
        queueSave(schemaString);
      }
    }
    if (saveInFlightRef.current) {
      publishAfterSavesRef.current = true;
      return;
    }
    publish();
  };
  const publish = () => {
    commitPublish({
      variables: { entityType, scope },
      onCompleted: () => {
        MESSAGING$.notifySuccess(t_i18n('Workflow successfully published'));
        setWorkflowDefinitionStatus({
          hasUnpublishedChanges: false,
          hasPublishedVersion: true,
          validationErrors: [],
        });
        // The mutation returns no states: refetch to get the status ids the publish just created
        onRefetch();
      },
      onError: (error) => {
        type PublishErrorData = { removedStates?: string[]; entityType?: string; errors?: WorkflowValidationError[] };
        const firstError = (error as { res?: { errors?: Array<{ message?: string; extensions?: { data?: PublishErrorData } }> } })
          ?.res?.errors?.[0];
        const data = firstError?.extensions?.data;
        // A refusal on validation carries the fresh errors: they replace the ones stored at save time
        if (data?.errors && data.errors.length > 0) {
          const freshErrors = [...data.errors];
          setWorkflowDefinitionStatus((prev) => ({ ...prev, validationErrors: freshErrors }));
          MESSAGING$.notifyError(
            <WorkflowValidationErrorsToastContent errors={freshErrors} t_i18n={t_i18n} statusTemplates={statusTemplates} />,
          );
          return;
        }
        const publishErrors: WorkflowValidationError[] = [{
          type: 'PUBLISH_ERROR',
          message: firstError?.message ?? t_i18n('An error occurred while publishing the workflow'),
          path: data?.removedStates?.map((s: string) => ({ id: s, entity_type: 'StatusTemplate' })) ?? [],
        }];
        MESSAGING$.notifyError(
          <WorkflowValidationErrorsToastContent errors={publishErrors} t_i18n={t_i18n} statusTemplates={statusTemplates} />,
        );
      },
    });
  };

  // Handle restore action — reloads the published version into the draft
  const handleRestore = () => {
    restoreWorkflowDefinition({
      variables: { entityType, scope },
      onCompleted: () => {
        // Directly reset local state to `initialNodes`/`initialEdges`.
        // The Relay store already holds the published states (only full queries update
        // `states`/`transitions`; mutation responses don't). So after deletion of all
        // nodes the store is unchanged → the sync useEffect won't fire on a refetch
        // that returns identical data. Calling setNodes here is the reliable path.
        setNodes(initialNodes);
        setEdges(initialEdges);
        nextSaveRef.current = null;
        loadSavedSchema(JSON.stringify(
          transformToWorkflowDefinition(initialNodes, initialEdges, workflowDefinition),
        ));
        setWorkflowDefinitionStatus({ hasUnpublishedChanges: false, hasPublishedVersion: true, validationErrors: [] });
        // Also refetch in case the store is stale (e.g. published version changed
        // after the initial page load). The sync useEffect handles that case.
        onRefetch();
      },
    });
  };

  // Edit status and transitions
  const [open, setOpen] = useState<boolean>(false);
  const [configPresetImportOpen, setConfigPresetImportOpen] = useState(false);
  const openConfigPresetImport = () => setConfigPresetImportOpen(true);
  const { hasPublishedVersion } = workflowDefinitionStatus;
  const [emptyStateRestoreConfirmOpen, setEmptyStateRestoreConfirmOpen] = useState(false);
  const [migrationOpen, setMigrationOpen] = useState(false);
  // The migration builds the workflow of the scope from its legacy statuses until one is published: it may replace a draft, never a published one.
  // Offered only when the scope still has legacy statuses to read.
  const legacyStatuses = scope === 'REQUEST_ACCESS' ? subType.statusesRequestAccess : subType.statuses;
  const canMigrate = !workflowDefinitionStatus.hasPublishedVersion && !NON_MIGRATABLE_ENTITY_TYPES.includes(entityType)
    && legacyStatuses.length > 0;
  const migrateLabel = scope === 'REQUEST_ACCESS' ? t_i18n('Migrate request access statuses') : t_i18n('Migrate statuses');
  const [selectedElement, setSelectedElement] = useState<Node | Edge>(emptyElement);
  const onNodeClick: NodeMouseHandler = useCallback(
    (_, node) => {
      getNode(node.id);
      // On placeholder click we need to give the parent status
      if (node.type === WorkflowNodeType.placeholder) {
        setSelectedElement({ ...node, source: node.id.replace('placeholder-', '') });
      } else {
        setSelectedElement(node);
      }
      setOpen(true);
    },
    [getNode],
  );

  // Opens the drawer that inserts a status (and a transition) in the middle of an edge.
  const openInsertDrawer = useCallback((edge: EdgeRef) => {
    setSelectedElement({
      id: edge.id,
      type: WorkflowNodeType.placeholder,
      data: { name: null, conditions: {} },
      position: { x: 0, y: 0 },
      source: edge.source,
      target: edge.target,
    });
    setOpen(true);
  }, []);
  const onEdgeClick: EdgeMouseHandler = useCallback(
    (_event, edge) => {
      // Transition edges open their own menu (insert a status, delete the connection).
      if (edge.type === WorkflowNodeType.transition) return;
      openInsertDrawer(edge);
    },
    [openInsertDrawer],
  );
  const deleteConnection = useDeleteConnection();
  const edgeActions = useMemo(() => ({ insertStatus: openInsertDrawer, deleteConnection }), [openInsertDrawer, deleteConnection]);

  const onConnect = useStatusConnection();
  useDeleteKey();

  // Hover highlight: the hovered node's neighbourhood stays lit and everything else dims. Nodes
  // and edges read it from HoverHighlightContext; the nodes/edges given to ReactFlow stay
  // untouched, so nothing about a hover reaches state, the drawer or the layout.
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const onNodeMouseEnter: NodeMouseHandler = useCallback((_, node) => setHoveredId(node.id), []);
  const onNodeMouseLeave: NodeMouseHandler = useCallback(() => setHoveredId(null), []);
  // The full-screen control lives in the panel of a non-empty workflow: emptied (reset, last status
  // removed), the editor leaves full screen rather than keep an overlay with no way out.
  useEffect(() => {
    if (isFullscreen && !nodes.length) exitFullscreen();
  }, [isFullscreen, nodes.length, exitFullscreen]);
  const highlight = useMemo(() => getHoverHighlight(hoveredId, nodes, edges), [hoveredId, nodes, edges]);
  return (
    <div ref={rootRef} style={{ width: '100%', height: '100%', margin: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
      <WorkflowEdgeActionsContext.Provider value={edgeActions}>
        <HoverHighlightContext.Provider value={highlight}>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onConnect={onConnect}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            onNodeClick={onNodeClick}
            onEdgeClick={onEdgeClick}
            onNodeMouseEnter={onNodeMouseEnter}
            onNodeMouseLeave={onNodeMouseLeave}
            fitView
            defaultViewport={defaultViewport}
            minZoom={0.2}
            fitViewOptions={fitViewOptions}
            nodesDraggable={false}
            // React Flow's delete key removes elements raw, which can leave a transition without
            // sources. useDeleteKey handles Backspace / Delete instead.
            deleteKeyCode={null}
            zoomOnDoubleClick={false}
            proOptions={proOptions}
            style={{ flex: 1, minHeight: 0 }}
          >
            <Panel
              position="top-left"
              style={{ display: 'grid', gridTemplateColumns: 'max-content max-content', alignItems: 'center', columnGap: 16, rowGap: 12 }}
              data-testid="workflow-top-left-panel"
            >
              {isRequestAccessScopeAvailable && (
                <WorkflowScopeSwitch scope={scope} onScopeChange={(nextScope) => onScopeChange?.(nextScope)} />
              )}
              {/* Opaque paper background so the graph edges passing behind never show through the label */}
              <EntityStatusSyncSetting sx={{ backgroundColor: theme.palette.background.paper, borderRadius: 1, px: 1.5, py: 0.5 }} />
              {isRequestAccessScopeAvailable && scope === 'REQUEST_ACCESS' && (
                // width 0 + min-width 100%: the select fills the first column, which the scope buttons size
                <div style={{ gridColumn: 1, width: 0, minWidth: '100%' }}>
                  <RequestAccessValidatorGroup />
                </div>
              )}
            </Panel>
            {nodes.length ? (
              <Panel position="top-right" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <IconButton
                      size="sm"
                      priority="secondary"
                      aria-label={isFullscreen ? t_i18n('Leave full screen') : t_i18n('Set full screen')}
                      aria-pressed={isFullscreen}
                      icon={<Icon name={isFullscreen ? 'minimize' : 'maximize-2'} size={16} />}
                      onClick={toggleFullscreen}
                      style={{ alignSelf: 'flex-end' }}
                    />
                  </TooltipTrigger>
                  <TooltipContent>
                    {isFullscreen ? t_i18n('Leave full screen') : t_i18n('Set full screen')}
                  </TooltipContent>
                </Tooltip>
                <PublishButton
                  validationStatus={workflowDefinitionStatus}
                  onPublish={handlePublish}
                  onReset={handleReset}
                  onRestore={handleRestore}
                  hasPublishedVersion={workflowDefinitionStatus.hasPublishedVersion}
                  isFullscreen={isFullscreen}
                />
                <Button
                  onClick={() => {
                    setSelectedElement({
                      id: NEW_STATUS_NAME,
                      type: WorkflowNodeType.placeholder,
                      data: {},
                      position: { x: 0, y: 0 },
                    });
                    setOpen(true);
                  }}
                >
                  {t_i18n('Add Status')}
                </Button>
                {canMigrate && (
                  <Button variant="secondary" onClick={() => setMigrationOpen(true)}>
                    {migrateLabel}
                  </Button>
                )}
                <WorkflowConfigPresetActions entityType={entityType} scope={scope} hasPublishedVersion={hasPublishedVersion} onImport={openConfigPresetImport} />
              </Panel>
            ) : (
              <Panel
                position="top-center"
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  gap: 12,
                  top: '40%',
                }}
              >
                <Typography variant="subtitle2" color={theme.palette.text.light} sx={{ textAlign: 'center' }}>
                  {canMigrate
                    ? t_i18n('This type has legacy statuses: migrate them to start your workflow, or define a new one by adding a Status.')
                    : t_i18n('Start to define your workflow by adding a Status.')}
                </Typography>
                {canMigrate && (
                  <Button onClick={() => setMigrationOpen(true)}>
                    {migrateLabel}
                  </Button>
                )}
                <Button
                  variant={canMigrate ? 'secondary' : 'primary'}
                  onClick={() => {
                    setSelectedElement({
                      id: NEW_STATUS_NAME,
                      type: WorkflowNodeType.placeholder,
                      data: {},
                      position: { x: 0, y: 0 },
                    });
                    setOpen(true);
                  }}
                >
                  {t_i18n('Add Status')}
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => setEmptyStateRestoreConfirmOpen(true)}
                  disabled={!workflowDefinitionStatus.hasPublishedVersion || !workflowDefinitionStatus.hasUnpublishedChanges}
                >
                  {t_i18n('Restore published version')}
                </Button>
                <WorkflowConfigPresetActions entityType={entityType} scope={scope} hasPublishedVersion={hasPublishedVersion} onImport={openConfigPresetImport} />
              </Panel>
            )}
          </ReactFlow>
        </HoverHighlightContext.Provider>
      </WorkflowEdgeActionsContext.Provider>
      <WorkflowEditionDrawer
        open={open}
        selectedElement={selectedElement}
        entityType={entityType}
        scope={scope}
        workflowStatusIds={workflowStatusIds}
        isFullscreen={isFullscreen}
        onClose={() => {
          setSelectedElement(emptyElement);
          setOpen(false);
        }}
      />
      <WorkflowConfigPresetImportDialog
        open={configPresetImportOpen}
        entityType={entityType}
        onClose={() => setConfigPresetImportOpen(false)}
        onImported={onRefetch}
      />
      <RestoreConfirmDialog
        open={emptyStateRestoreConfirmOpen}
        onClose={() => setEmptyStateRestoreConfirmOpen(false)}
        onConfirm={() => {
          setEmptyStateRestoreConfirmOpen(false);
          handleRestore();
        }}
      />
      {canMigrate && (
        <WorkflowMigrationDialog
          entityType={entityType}
          scope={scope}
          open={migrationOpen}
          onClose={() => setMigrationOpen(false)}
          onMigrated={onRefetch}
        />
      )}
    </div>
  );
};
export default Workflow;
