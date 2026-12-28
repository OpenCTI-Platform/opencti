import React, { Suspense, useState } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import Card from '../../../../components/common/card/Card';
import DataTableWithoutFragment from '../../../../components/dataGrid/DataTableWithoutFragment';
import { DataTableVariant } from '../../../../components/dataGrid/dataTableTypes';
import { NO_DATA_WIDGET_MESSAGE } from '../../../../components/dashboard/WidgetNoData';
import { useFormatter } from '../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import Security from '../../../../utils/Security';
import useRelationshipLineDisplay, { RelationshipLine } from './views/useRelationshipLineDisplay';
import {
  SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery,
  SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery$variables,
} from './__generated__/SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery.graphql';

const ROW_HEIGHT = 50;
const LATEST_COUNT = 8;

// The lines read the same fields as the relationships view of the knowledge tabs, unmasked: the table gets plain data.
// A connection, so that a relationship deleted from its menu leaves the list.
const simpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery = graphql`
  query SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery(
    $fromOrToId: [String]!
    $relationship_type: [String]
    $orderBy: StixCoreRelationshipsOrdering
    $orderMode: OrderingMode
    $count: Int!
  ) {
    stixCoreRelationships(
      fromOrToId: $fromOrToId
      relationship_type: $relationship_type
      orderBy: $orderBy
      orderMode: $orderMode
      first: $count
    ) @connection(key: "Pagination_stixCoreRelationships") {
      edges {
        node {
          ...EntityStixCoreRelationshipsRelationshipsViewLine_node @relay(mask: false)
        }
      }
    }
  }
`;

interface LatestRelationshipsTableProps {
  queryRef: PreloadedQuery<SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery>;
  paginationOptions: SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery$variables;
  stixObjectOrStixRelationshipId: string;
  stixObjectOrStixRelationshipLink: string;
}

const LatestRelationshipsTable = ({
  queryRef,
  paginationOptions,
  stixObjectOrStixRelationshipId,
  stixObjectOrStixRelationshipLink,
}: LatestRelationshipsTableProps) => {
  const { t_i18n } = useFormatter();
  const [rootRef, setRootRef] = useState<HTMLDivElement | undefined>();
  const data = usePreloadedQuery(simpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery, queryRef);
  const lineDisplay = useRelationshipLineDisplay({
    entityId: stixObjectOrStixRelationshipId,
    entityLink: stixObjectOrStixRelationshipLink,
    allDirections: true,
  });
  const lineActions = lineDisplay.actions({ paginationOptions });

  const relationships = (data.stixCoreRelationships?.edges ?? []).map((edge) => edge.node) as unknown as RelationshipLine[];
  if (relationships.length === 0) {
    return (
      <div style={{ display: 'table', height: '100%', width: '100%', paddingTop: 15, paddingBottom: 15 }}>
        <span style={{ display: 'table-cell', verticalAlign: 'middle', textAlign: 'center' }}>
          {t_i18n(NO_DATA_WIDGET_MESSAGE)}
        </span>
      </div>
    );
  }
  return (
    <div style={{ height: relationships.length * ROW_HEIGHT }} ref={(r) => setRootRef(r ?? undefined)}>
      <DataTableWithoutFragment
        dataColumns={{
          relationship_type: { ...lineDisplay.relationshipTypeColumn, percentWidth: 20 },
          entity_type: { ...lineDisplay.entityTypeColumn, percentWidth: 20 },
          name: { ...lineDisplay.nameColumn(false), percentWidth: 40 },
          created_at: { label: 'Platform creation date', percentWidth: 20 },
        }}
        data={relationships}
        globalCount={relationships.length}
        rootRef={rootRef}
        storageKey={`latest-relationships-${stixObjectOrStixRelationshipId}`}
        hideHeaders
        variant={DataTableVariant.inline}
        getComputeLink={lineDisplay.getComputeLink}
        icon={lineDisplay.icon}
        // The inferred rule is shown to everyone, the menu only to the users who can edit the knowledge
        actions={(node: RelationshipLine) => (node.is_inferred
          ? lineActions(node)
          : <Security needs={[KNOWLEDGE_KNUPDATE]}>{lineActions(node)}</Security>
        )}
      />
    </div>
  );
};

interface SimpleStixObjectOrStixRelationshipStixCoreRelationshipsProps {
  stixObjectOrStixRelationshipId: string;
  stixObjectOrStixRelationshipLink: string;
  relationshipType?: string;
}

// The "Latest created relationships" list of the overviews: the 8 relationships of the object created last
const SimpleStixObjectOrStixRelationshipStixCoreRelationships = ({
  stixObjectOrStixRelationshipId,
  stixObjectOrStixRelationshipLink,
  relationshipType,
}: SimpleStixObjectOrStixRelationshipStixCoreRelationshipsProps) => {
  const { t_i18n } = useFormatter();
  const paginationOptions: SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery$variables = {
    count: LATEST_COUNT,
    fromOrToId: [stixObjectOrStixRelationshipId],
    relationship_type: relationshipType ? [relationshipType] : ['stix-core-relationship'],
    orderBy: 'created_at',
    orderMode: 'desc',
  };
  const queryRef = useQueryLoading<SimpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery>(
    simpleStixObjectOrStixRelationshipStixCoreRelationshipsQuery,
    paginationOptions,
  );
  const loader = <Loader variant={LoaderVariant.inElement} />;
  return (
    <Card padding="horizontal" title={t_i18n('Latest created relationships')}>
      {queryRef ? (
        <Suspense fallback={loader}>
          <LatestRelationshipsTable
            queryRef={queryRef}
            paginationOptions={paginationOptions}
            stixObjectOrStixRelationshipId={stixObjectOrStixRelationshipId}
            stixObjectOrStixRelationshipLink={stixObjectOrStixRelationshipLink}
          />
        </Suspense>
      ) : loader}
    </Card>
  );
};

export default SimpleStixObjectOrStixRelationshipStixCoreRelationships;
