import { graphql, PreloadedQuery, useFragment } from 'react-relay';
import React, { CSSProperties, Suspense, useEffect, useMemo, useRef } from 'react';
import { useSettingsMessagesBannerHeight } from '@components/settings/settings_messages/SettingsMessagesBanner';
import { useTheme } from '@mui/material/styles';
import { knowledgeGraphStixCoreObjectQuery, knowledgeGraphStixRelationshipQuery } from '@components/common/containers/KnowledgeGraphQuery';
import fetchMetaObjectsCount from '@components/workspaces/investigations/utils/fetchMetaObjectsCount';
import WorkspaceHeader from '@components/workspaces/workspaceHeader/WorkspaceHeader';
import { useInvestigationState } from '@components/workspaces/investigations/utils/useInvestigationState';
import useInvestigationObjects from '@components/workspaces/investigations/utils/useInvestigationObjects';
import { InvestigationGraphObjectsQuery } from './__generated__/InvestigationGraphObjectsQuery.graphql';
import { InvestigationGraphObjects_fragment$key } from './__generated__/InvestigationGraphObjects_fragment.graphql';
import { InvestigationGraphQuery$data } from './__generated__/InvestigationGraphQuery.graphql';
import useInvestigationGraphEdit from './useInvestigationGraphEdit';
import { InvestigationGraphData_fragment$key } from './__generated__/InvestigationGraphData_fragment.graphql';
import useInvestigationGraphUpdateEntities from './useInvestigationGraphUpdateEntities';
import { InvestigationGraph_fragment$key } from './__generated__/InvestigationGraph_fragment.graphql';
import type { Theme } from '../../../../components/Theme';
import Graph from '../../../../components/graph/Graph';
import { OctiGraphPositions } from '../../../../components/graph/graph.types';
import { GraphProvider, useGraphContext } from '../../../../components/graph/GraphContext';
import GraphToolbar, { GraphToolbarProps } from '../../../../components/graph/GraphToolbar';
import { deserializeObjectB64, serializeObjectB64 } from '../../../../utils/object';
import useGraphInteractions from '../../../../components/graph/utils/useGraphInteractions';
import usePreloadedPaginationFragment from '../../../../utils/hooks/usePreloadedPaginationFragment';
import useDebounceCallback from '../../../../utils/hooks/useDebounceCallback';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import Loader from '../../../../components/Loader';
import { ObjectToParse } from '../../../../components/graph/utils/useGraphParser';
import { useFormatter } from '../../../../components/i18n';
import { useGetCurrentUserAccessRight } from '../../../../utils/authorizedMembers';
import useGranted, { EXPLORE_EXUPDATE, INVESTIGATION_INUPDATE } from '../../../../utils/hooks/useGranted';
import InvestigationViewSwitcher, { INVESTIGATION_MATRIX_EXPORT_ID, useInvestigationView } from './InvestigationViewSwitcher';
import InvestigationMatrix from './matrix/InvestigationMatrix';
import { useInvestigationMatrixFilters, useInvestigationMatrixSettings } from './matrix/investigationMatrixSettings';
import prepareMatrixCapture from './matrix/prepareMatrixCapture';
import InvestigationExpandOnOpen from './InvestigationExpandOnOpen';

const investigationGraphDataFragment = graphql`
  fragment InvestigationGraphData_fragment on Workspace {
    graph_data
  }
`;

const investigationGraphFragment = graphql`
  fragment InvestigationGraph_fragment on Workspace {
    id
    name
    description
    manifest
    tags
    type
    owner {
      id
      name
      entity_type
    }
    currentUserAccessRight
    ...WorkspaceEditionContainer_workspace
    ...WorkspaceHeaderFragment
  }
`;

const investigationGraphObjectsQuery = graphql`
  query InvestigationGraphObjectsQuery($id: String!, $count: Int!, $cursor: ID) {
    ...InvestigationGraphObjects_fragment
    @arguments(
      id: $id
      count: $count
      cursor: $cursor
    )
  }
`;

const investigationGraphObjectsFragment = graphql`
  fragment InvestigationGraphObjects_fragment on Query
  @refetchable(queryName: "InvestigationGraphObjectsRefetchQuery")
  @argumentDefinitions(
    id: { type: "String!" }
    cursor: { type: "ID" }
    count: { type: "Int", defaultValue: 15 }
  ) {
    workspace(id: $id) {
      objects(first: $count, after: $cursor)
      @connection(key: "Pagination_investigationGraph_objects") {
        pageInfo {
          endCursor
          hasNextPage
          globalCount
        }
        edges {
          node {
            ... on BasicObject {
              id
              standard_id
              entity_type
              parent_types
            }
            ... on StixCoreObject {
              is_inferred
              created_at
              numberOfConnectedElement
              createdBy {
                ... on Identity {
                  id
                  name
                  entity_type
                }
              }
              objectMarking {
                id
                definition_type
                definition
                x_opencti_order
                x_opencti_color
              }
            }
            ... on StixDomainObject {
              created
              confidence
              numberOfConnectedElement
            }
            ... on AttackPattern {
              name
              x_mitre_id
            }
            ... on Campaign {
              name
              first_seen
            }
            ... on CourseOfAction {
              name
            }
            ... on Note {
              attribute_abstract
              content
            }
            ... on ObservedData {
              name
              first_observed
              last_observed
            }
            ... on Opinion {
              opinion
            }
            ... on Report {
              name
              published
            }
            ... on Grouping {
              name
              description
            }
            ... on SecurityCoverage {
              name
              description
            }
            ... on SecurityCoverageResult {
              name
              description
            }
            ... on Individual {
              name
            }
            ... on Organization {
              name
            }
            ... on Sector {
              name
            }
            ... on System {
              name
            }
            ... on SecurityPlatform {
              name
            }
            ... on SecurityCoverage {
              name
            }
            ... on Indicator {
              name
              valid_from
            }
            ... on Infrastructure {
              name
            }
            ... on IntrusionSet {
              name
            }
            ... on Position {
              name
            }
            ... on City {
              name
            }
            ... on AdministrativeArea {
              name
            }
            ... on Country {
              name
            }
            ... on Region {
              name
            }
            ... on Malware {
              name
              first_seen
              last_seen
            }
            ... on MalwareAnalysis {
              result_name
            }
            ... on ThreatActor {
              name
              first_seen
              last_seen
            }
            ... on Tool {
              name
            }
            ... on Vulnerability {
              name
            }
            ... on Incident {
              name
              first_seen
              last_seen
            }
            ... on Event {
              name
              description
              start_time
              stop_time
            }
            ... on Channel {
              name
              description
            }
            ... on Narrative {
              name
              description
            }
            ... on Language {
              name
            }
            ... on DataComponent {
              name
            }
            ... on DataSource {
              name
            }
            ... on Case {
              name
            }
            ... on StixCyberObservable {
              observable_value
            }
            ... on StixFile {
              observableName: name
              x_opencti_additional_names
              hashes {
                algorithm
                hash
              }
            }
            ... on StixMetaObject {
              created
            }
            ... on Label {
              value
              color
            }
            ... on KillChainPhase {
              kill_chain_name
              phase_name
            }
            ... on MarkingDefinition {
              definition
              x_opencti_color
            }
            ... on ExternalReference {
              url
              source_name
            }
            ... on BasicRelationship {
              id
              entity_type
              parent_types
            }
            ... on StixRelationship {
              from {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                  start_time
                  stop_time
                }
              }
              to {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
            }
            ... on StixRefRelationship {
              relationship_type
              created_at
            }
            ... on StixCoreRelationship {
              relationship_type
              start_time
              stop_time
              confidence
              is_inferred
              created
              created_at
              createdBy {
                ... on Identity {
                  id
                  name
                  entity_type
                }
              }
              objectMarking {
                id
                definition_type
                definition
                x_opencti_order
                x_opencti_color
              }
            }
            ... on StixSightingRelationship {
              relationship_type
              first_seen
              last_seen
              confidence
              created
              is_inferred
              from {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              to {
                ... on BasicObject {
                  id
                  standard_id
                  entity_type
                  parent_types
                }
                ... on BasicRelationship {
                  id
                  entity_type
                  parent_types
                }
                ... on StixCoreRelationship {
                  relationship_type
                }
              }
              created_at
              createdBy {
                ... on Identity {
                  id
                  name
                  entity_type
                }
              }
              objectMarking {
                id
                definition_type
                definition
                x_opencti_order
                x_opencti_color
              }
            }
          }
        }
      }
    }
  }
`;

export const investigationGraphQuery = graphql`
  query InvestigationGraphQuery($id: String!) {
    workspace(id: $id) {
      ...InvestigationGraph_fragment
      ...InvestigationGraphData_fragment
    }
  }
`;

// To count the number of relationships for MetaObjects and Identities.
//
// /!\ It counts only rels that point towards given ids. So the value may not be
// exactly the total number of rels in some cases when entities (Identities) also
// have relations where there are the source of the relation.
// This issue can be fixed by making a second query fetching the count in the
// other direction.
export const investigationGraphCountRelToQuery = graphql`
  query InvestigationGraphStixCountRelToQuery($objectIds: [String!]!) {
    stixRelationshipsDistribution(
      field: "internal_id"
      isTo: true
      operation: count
      toId: $objectIds
      relationship_type: "stix-relationship"
    ) {
      label
      value
    }
  }
`;

interface InvestigationGraphComponentProps {
  totalData: number;
  currentData: number;
  dataInvestigation: InvestigationGraph_fragment$key;
  allObjects?: ObjectToParse[];
}

const InvestigationGraphComponent = ({
  totalData,
  currentData,
  dataInvestigation,
  allObjects,
}: InvestigationGraphComponentProps) => {
  const ref = useRef(null);
  const theme = useTheme<Theme>();
  const { t_i18n } = useFormatter();
  const view = useInvestigationView();
  const bannerHeight = useSettingsMessagesBannerHeight();
  const { rawObjects, readOnly } = useGraphContext();

  const {
    addLink,
    setLoadingCurrent,
    setLoadingTotal,
    rebuildGraphData,
  } = useGraphInteractions();

  // Values of the last render: addInGraph awaits its requests, so it ends several renders after the one it started in.
  const latestGraph = useRef({ rawObjects, rebuildGraphData });
  useEffect(() => {
    latestGraph.current = { rawObjects, rebuildGraphData };
  });

  const investigation = useFragment(investigationGraphFragment, dataInvestigation);

  // Held here, not in the matrix, which unmounts on the graph view: the toolbar settings survive a view switch.
  const [matrixSettings, changeMatrixSettings] = useInvestigationMatrixSettings(investigation.id);
  const [matrixFilters, changeMatrixFilters, clearMatrixFilters] = useInvestigationMatrixFilters(investigation.id);

  const {
    addInvestigationOpInStack,
    getOpsUntilExpand,
  } = useInvestigationState(investigation.id);

  useEffect(() => {
    setLoadingTotal(totalData);
    setLoadingCurrent(currentData);
  }, [totalData, currentData]);

  const [commitEditPositions] = useInvestigationGraphEdit();
  const [commitUpdateEntities] = useInvestigationGraphUpdateEntities();

  const headerHeight = 64;
  const paddingHeight = 24;
  const titleHeight = 36;
  const toolbarHeight = 54;
  const totalHeight = bannerHeight + headerHeight + paddingHeight + titleHeight + toolbarHeight;
  const graphContainerStyle: CSSProperties = {
    margin: `0 -${theme.spacing(3)}`,
    height: `calc(100vh - ${totalHeight}px)`,
    position: 'relative',
  };

  const savePositions = (positions: OctiGraphPositions) => {
    // The server refuses the positions of a member who cannot change the investigation: they stay in this view only.
    if (readOnly) return;
    commitEditPositions({
      variables: {
        id: investigation.id,
        input: [{
          key: 'graph_data',
          value: [serializeObjectB64(positions)],
        }],
      },
    });
  };

  const updateInvestigationEntitiesGraph = (
    ids: string[],
    operation: 'add' | 'remove' | 'replace',
    onCompleted?: () => void,
    onError?: (error: Error) => void,
  ) => {
    commitUpdateEntities({
      variables: {
        id: investigation.id,
        input: [{
          key: 'investigated_entities_ids',
          operation,
          value: ids,
        }],
      },
      onCompleted,
      onError,
    });
  };

  const addRelationInGraph = (rel: ObjectToParse) => {
    updateInvestigationEntitiesGraph([rel.id], 'add', () => addLink(rel));
  };

  const addInGraph = async (newObjects: ObjectToParse[], signal?: AbortSignal) => {
    // Saved only once ready: a failure leaves the investigation as it was.
    const objectsWithCounts = await fetchMetaObjectsCount(newObjects);
    signal?.throwIfAborted();
    // Drawn only once saved, so that the graph shows what a reload gives back.
    await new Promise<void>((resolve, reject) => {
      updateInvestigationEntitiesGraph(newObjects.map((o) => o.id), 'add', () => resolve(), reject);
    });
    const { rawObjects: currentObjects, rebuildGraphData: rebuild } = latestGraph.current;
    const currentIds = new Set(currentObjects.map((o) => o.id));
    rebuild([...currentObjects, ...objectsWithCounts.filter((o) => !currentIds.has(o.id))]);
  };

  const removeInGraph: GraphToolbarProps['onRemove'] = (ids, onCompleted) => {
    updateInvestigationEntitiesGraph(ids, 'remove', onCompleted);
  };

  const replaceInGraph = (ids: string[], onCompleted: () => void) => {
    updateInvestigationEntitiesGraph(ids, 'replace', onCompleted);
  };

  const remove: GraphToolbarProps['onRemove'] = (ids, onCompleted) => {
    const removed = rawObjects.filter((o) => ids.includes(o.id));
    addInvestigationOpInStack({
      type: 'remove',
      dateTime: new Date().getTime(),
      objects: removed,
    });
    removeInGraph(ids, onCompleted);
  };

  const expand = async (newObjects: ObjectToParse[], signal?: AbortSignal) => {
    await addInGraph(newObjects, signal);
    addInvestigationOpInStack({
      type: 'expand',
      dateTime: new Date().getTime(),
      objectsIds: newObjects.map((e) => e.id),
    });
  };

  const rollback: GraphToolbarProps['onInvestigationRollback'] = () => {
    const opsToRollback = getOpsUntilExpand();
    if (opsToRollback.length > 0) {
      let objectsToKeep = rawObjects;
      opsToRollback.forEach((operation) => {
        if (operation.type === 'expand' || operation.type === 'add') {
          // Remove objects that were added during the expansion.
          objectsToKeep = objectsToKeep.filter((o) => !operation.objectsIds.includes(o.id));
        } else if (operation.type === 'remove') {
          // Re-add objects that were removed.
          objectsToKeep = [...objectsToKeep, ...operation.objects];
        }
      });
      replaceInGraph(
        objectsToKeep.map((o) => o.id),
        () => rebuildGraphData(objectsToKeep),
      );
    }
  };

  const addRelation: GraphToolbarProps['onAddRelation'] = (rel) => {
    addInvestigationOpInStack({
      type: 'add',
      dateTime: new Date().getTime(),
      objectsIds: [rel.id],
    });
    addRelationInGraph(rel);
  };

  // The image (matrix toolbar) and the PDF (header) of the matrix view share their name.
  const matrixExportName = `${investigation.name} - ${t_i18n('Matrix view')}`;

  return (
    <div style={{ display: 'flex', flexFlow: 'column' }}>
      <WorkspaceHeader
        data={investigation}
        variant="investigation"
        handleAddWidget={undefined}
        adjust={undefined}
        exportElementId={view === 'matrix' ? INVESTIGATION_MATRIX_EXPORT_ID : undefined}
        exportName={view === 'matrix' ? matrixExportName : undefined}
        prepareExportCapture={view === 'matrix' ? prepareMatrixCapture : undefined}
        viewSwitcher={<InvestigationViewSwitcher investigationId={investigation.id} />}
      />
      <div style={graphContainerStyle} ref={ref}>
        {/* The graph is never unmounted: hiding it keeps zoom, positions and selection. */}
        <div style={{ visibility: view === 'matrix' ? 'hidden' : 'visible', height: '100%' }}>
          <Graph parentRef={ref} onPositionsChanged={savePositions}>
            <GraphToolbar
              onUnfixNodes={() => savePositions({})}
              stixCoreObjectRefetchQuery={knowledgeGraphStixCoreObjectQuery}
              relationshipRefetchQuery={knowledgeGraphStixRelationshipQuery}
              entity={investigation}
              onAddRelation={addRelation}
              onRemove={remove}
              onInvestigationExpand={expand}
              onInvestigationRollback={rollback}
            />
          </Graph>
          <InvestigationExpandOnOpen objects={allObjects} onExpand={expand} />
        </div>
        {view === 'matrix' && (
          <div style={{ position: 'absolute', inset: 0, overflow: 'auto' }}>
            <InvestigationMatrix
              settings={matrixSettings}
              onSettingsChange={changeMatrixSettings}
              filters={matrixFilters}
              onFiltersChange={changeMatrixFilters}
              onFiltersClear={clearMatrixFilters}
              exportName={matrixExportName}
            />
          </div>
        )}
      </div>
    </div>
  );
};

const REFETCH_DEBOUNCE_MS = 50;

interface InvestigationGraphLoaderProps
  extends Omit<InvestigationGraphComponentProps, 'currentData' | 'totalData' | 'allObjects'> {
  investigationId: string;
  dataPositions: InvestigationGraphData_fragment$key;
  queryObjectsRef: PreloadedQuery<InvestigationGraphObjectsQuery>;
  pageSize: number;
}

const InvestigationGraphLoader = ({
  investigationId,
  dataPositions,
  queryObjectsRef,
  pageSize,
  ...otherProps
}: InvestigationGraphLoaderProps) => {
  const localStorageKey = `investigation-graph-${investigationId}`;
  const { currentUserAccessRight } = useFragment(investigationGraphFragment, otherProps.dataInvestigation);
  const { canEdit } = useGetCurrentUserAccessRight(currentUserAccessRight);
  // Every change to the graph goes through workspaceFieldPatch, which needs one of these capabilities.
  const canUpdateWorkspace = useGranted([EXPLORE_EXUPDATE, INVESTIGATION_INUPDATE]);

  const {
    data: { workspace },
    hasMore,
    loadMore,
    isLoadingMore,
  } = usePreloadedPaginationFragment<
    InvestigationGraphObjectsQuery,
    InvestigationGraphObjects_fragment$key
  >({
    linesQuery: investigationGraphObjectsQuery,
    linesFragment: investigationGraphObjectsFragment,
    queryRef: queryObjectsRef,
  });

  // Use a debounce to avoid spamming too quickly the backend.
  const debounceFetchMore = useDebounceCallback(
    () => {
      loadMore(pageSize);
    },
    REFETCH_DEBOUNCE_MS,
  );
  // When finishing fetching a page, get the next if any.
  useEffect(() => {
    if (!isLoadingMore() && hasMore()) {
      debounceFetchMore();
    }
  }, [isLoadingMore(), hasMore()]);

  const { graph_data } = useFragment(investigationGraphDataFragment, dataPositions);

  // The loaded count only moves once the matching objects are published.
  const { objects, loadedCount: dataLoaded } = useInvestigationObjects(workspace);
  const allLoaded = !hasMore() && dataLoaded === (workspace?.objects?.edges?.length ?? 0);

  const positions = useMemo(() => deserializeObjectB64(graph_data), [graph_data]);

  return (
    <GraphProvider
      localStorageKey={localStorageKey}
      objects={objects}
      positions={positions}
      context="investigation"
      readOnly={!canEdit || !canUpdateWorkspace}
    >
      <InvestigationGraphComponent
        currentData={dataLoaded}
        totalData={workspace?.objects?.pageInfo.globalCount ?? 1}
        allObjects={allLoaded ? objects : undefined}
        {...otherProps}
      />
    </GraphProvider>
  );
};

interface InvestigationGraphProps {
  id: string;
  data: NonNullable<InvestigationGraphQuery$data['workspace']>;
}

const InvestigationGraph = ({
  id,
  data,
}: InvestigationGraphProps) => {
  const PAGE_SIZE = 500;
  const queryObjectsRef = useQueryLoading<InvestigationGraphObjectsQuery>(
    investigationGraphObjectsQuery,
    { id, count: PAGE_SIZE },
  );

  if (!queryObjectsRef) return null;

  return (
    <Suspense fallback={<Loader />}>
      {/* Keyed by investigation: opening another one remounts the graph, its objects and the matrix, so
          nothing of the previous investigation is shown while the new one loads. */}
      <InvestigationGraphLoader
        key={id}
        pageSize={PAGE_SIZE}
        queryObjectsRef={queryObjectsRef}
        investigationId={id}
        dataPositions={data}
        dataInvestigation={data}
      />
    </Suspense>
  );
};

export default InvestigationGraph;
