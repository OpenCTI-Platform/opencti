import Workflow from './workflow/Workflow';
import { REQUEST_ACCESS_AUTHOR_KEY, REQUEST_ACCESS_ENTITY_TYPE } from './workflow/utils';
import { ReactFlowProvider } from 'reactflow';
import { ErrorBoundary } from '../../Error';
import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import useQueryLoading, { useQueryLoadingWithLoadQuery } from '../../../../utils/hooks/useQueryLoading';
import { SubTypeWorkflowQuery, SubTypeWorkflowQuery$data } from './__generated__/SubTypeWorkflowQuery.graphql';
import { SubTypeWorkflowDependenciesQuery } from './__generated__/SubTypeWorkflowDependenciesQuery.graphql';
import Loader from '../../../../components/Loader';
import { Suspense, useCallback, useEffect, useState } from 'react';

export const workflowQuery = graphql`
  query SubTypeWorkflowQuery($entityType: String!, $allowDraft: Boolean, $scope: StatusScope) {
    workflowDefinition(entityType: $entityType, allowDraft: $allowDraft, scope: $scope) {
      id
      name
      published
      hasPublishedVersion
      errors {
        type
        message
        path {
          id
          entity_type
        }
      }
      initialState
      states {
        statusId
        workflowStatusId
        order
        requestAccessOutcome
        onExit{
          type
          params
        }
        onEnter {
          type
          params
        }
      }
      transitions {
        event
        from
        to
        asyncActions {
          type
          params
        }
        syncActions {
          type
          params
        }
        conditions
        comment
        closingReason
      }
    }
    statusTemplates(search: "") {
      edges {
        node {
          id
          name
          color
        }
      }
    }
  }
`;

export const workflowDependenciesQuery = graphql`
  query SubTypeWorkflowDependenciesQuery($memberFilters: FilterGroup) {
    members(filters: $memberFilters) {
      edges {
        node {
          id
          entity_type
          name
        }
      }
    }
  }
`;

type ActionParams = {
  authorized_members?: { id: string; groups_restriction_ids?: string[] }[];
  actions?: { context?: { values?: string[] } }[];
  organizations?: string[];
};

type ActionList = { type: string; params: unknown }[];

/**
 * Extracts the unique entity IDs referenced by a workflow definition's actions,
 * so that only the relevant members are fetched.
 */
export const extractWorkflowMembersIds = (
  workflowDefinition: SubTypeWorkflowQuery$data['workflowDefinition'],
): string[] => {
  if (!workflowDefinition) return [];

  const allActionLists = [
    ...workflowDefinition.states.flatMap((s) => [s.onEnter, s.onExit]),
    ...workflowDefinition.transitions.flatMap((t) => [t.asyncActions, t.syncActions]),
  ];

  const collected = allActionLists.flatMap((actions) => {
    // Get member IDs from updateAuthorizedMembers actions
    const memberIds = (actions ?? [] as ActionList)
      ?.filter((action) => action.type === 'updateAuthorizedMembers')
      .flatMap((action) => (action.params as ActionParams).authorized_members ?? [])
      .flatMap((authorizedMember) => [authorizedMember.id, ...(authorizedMember.groups_restriction_ids ?? [])]);

    // Get organization IDs from asyncBulkAction actions
    const orgIds = (actions ?? [] as ActionList)
      ?.filter((action) => action.type === 'asyncBulkAction')
      .flatMap((action) => (action.params as ActionParams).actions?.[0]?.context?.values ?? []);

    // Get organization IDs from shareRequestedEntities actions ('AUTHOR' is a dynamic key, not an entity)
    const requestedEntitiesOrgIds = (actions ?? [] as ActionList)
      ?.filter((action) => action.type === 'shareRequestedEntities')
      .flatMap((action) => (action.params as ActionParams).organizations ?? [])
      .filter((id) => id !== REQUEST_ACCESS_AUTHOR_KEY);

    return [...memberIds, ...orgIds, ...requestedEntitiesOrgIds];
  });

  // Remove duplicates and falsy values
  return Array.from(new Set(collected)).filter(Boolean) as string[];
};

export type WorkflowScope = NonNullable<SubTypeWorkflowQuery['variables']['scope']>;

interface WorkflowWithDependenciesProps {
  queryRef: PreloadedQuery<SubTypeWorkflowQuery>;
  onRefetch: () => void;
  entityType: string;
  scope: WorkflowScope;
  onScopeChange: (scope: WorkflowScope) => void;
}

const WorkflowWithDependencies = ({ queryRef, onRefetch, entityType, scope, onScopeChange }: WorkflowWithDependenciesProps) => {
  const { workflowDefinition } = usePreloadedQuery<SubTypeWorkflowQuery>(workflowQuery, queryRef);
  const memberIds = extractWorkflowMembersIds(workflowDefinition);

  const depsQueryRef = useQueryLoading<SubTypeWorkflowDependenciesQuery>(workflowDependenciesQuery,
    {
      memberFilters: memberIds.length
        ? ({ mode: 'and' as const, filters: [{ key: ['id'], values: memberIds }], filterGroups: [] })
        : null,
    },
  );

  if (!depsQueryRef) return <Loader />;

  return (
    <Suspense fallback={<Loader />}>
      <Workflow
        queryRef={queryRef}
        depsQueryRef={depsQueryRef}
        onRefetch={onRefetch}
        entityType={entityType}
        scope={scope}
        onScopeChange={onScopeChange}
      />
    </Suspense>
  );
};

interface ScopedSubTypeWorkflowProps {
  entityType: string;
  scope: WorkflowScope;
  onScopeChange: (scope: WorkflowScope) => void;
  /** Viewport height taken by the page around the canvas, in px */
  heightOffset: number;
}

// Bottom margin kept under the canvas so its controls stay inside the visible window
const CANVAS_BOTTOM_GAP = 16;
const CANVAS_MIN_HEIGHT = 320;

/**
 * Height that brings the canvas down to the bottom of the window from where it really starts.
 * A fixed offset misses banners and wrapping headers, which pushed the canvas bottom (and the
 * controls pinned to it) below the fold. Null until measured: the caller falls back to its offset.
 */
const useCanvasHeight = (element: HTMLDivElement | null) => {
  const [height, setHeight] = useState<number | null>(null);
  useEffect(() => {
    if (!element) return undefined;
    const measure = () => {
      const { top } = element.getBoundingClientRect();
      setHeight(Math.max(CANVAS_MIN_HEIGHT, Math.round(window.innerHeight - top - CANVAS_BOTTOM_GAP)));
    };
    measure();
    window.addEventListener('resize', measure);
    // The canvas can be pushed down after mount (banner, late layout): re-measure when the page body changes size.
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure);
    observer?.observe(document.body);
    return () => {
      window.removeEventListener('resize', measure);
      observer?.disconnect();
    };
  }, [element]);
  return height;
};

const ScopedSubTypeWorkflow = ({ entityType, scope, onScopeChange, heightOffset }: ScopedSubTypeWorkflowProps) => {
  // State, not a ref object: the canvas mounts after Suspense resolves, and the effect must re-run then.
  const [canvasElement, setCanvasElement] = useState<HTMLDivElement | null>(null);
  const [workflowQueryRef, loadWorkflowQuery] = useQueryLoadingWithLoadQuery<SubTypeWorkflowQuery>(
    workflowQuery,
    { entityType, allowDraft: true, scope },
    { fetchPolicy: 'network-only' },
  );

  const handleRefetch = useCallback(() => {
    loadWorkflowQuery({ entityType, allowDraft: true, scope }, { fetchPolicy: 'network-only' });
  }, [loadWorkflowQuery, entityType, scope]);

  const canvasHeight = useCanvasHeight(canvasElement);

  if (!workflowQueryRef) {
    return <Loader />;
  }

  return (
    <Suspense fallback={<Loader />}>
      <ErrorBoundary>
        <div
          ref={setCanvasElement}
          style={{ width: '100%', height: canvasHeight ?? `calc(100vh - ${heightOffset}px)`, marginBottom: canvasHeight ? 0 : '-50px' }}
        >
          <ReactFlowProvider>
            <WorkflowWithDependencies
              queryRef={workflowQueryRef}
              onRefetch={handleRefetch}
              entityType={entityType}
              scope={scope}
              onScopeChange={onScopeChange}
            />
          </ReactFlowProvider>
        </div>
      </ErrorBoundary>
    </Suspense>
  );
};

interface SubTypeWorkflowProps {
  entityType?: string;
  /** Viewport height taken by the page around the canvas, in px */
  heightOffset?: number;
}

const SubTypeWorkflowForType = ({ entityType, heightOffset }: { entityType: string; heightOffset: number }) => {
  const [requestedScope, setRequestedScope] = useState<WorkflowScope>('GLOBAL');
  // The scope chosen on Case-Rfi must not follow the user to another entity type.
  const scope = entityType === REQUEST_ACCESS_ENTITY_TYPE ? requestedScope : 'GLOBAL';

  // Keyed by scope: each scope edits its own definition, so nothing of the other one
  // (graph, publish status, pending autosave) may leak across the switch.
  return (
    <ScopedSubTypeWorkflow
      key={scope}
      entityType={entityType}
      scope={scope}
      onScopeChange={setRequestedScope}
      heightOffset={heightOffset}
    />
  );
};

const SubTypeWorkflow = ({ entityType = 'DraftWorkspace', heightOffset = 250 }: SubTypeWorkflowProps) => {
  // Keyed by entity type: coming back to Case-Rfi reopens it on the Global scope.
  return <SubTypeWorkflowForType key={entityType} entityType={entityType} heightOffset={heightOffset} />;
};

export default SubTypeWorkflow;
