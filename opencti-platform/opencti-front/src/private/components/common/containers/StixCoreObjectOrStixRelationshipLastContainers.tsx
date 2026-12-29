import React, { Suspense, useState } from 'react';
import { useLocation } from 'react-router';
import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import Card from '@common/card/Card';
import { useFormatter } from '../../../../components/i18n';
import DataTableWithoutFragment from '../../../../components/dataGrid/DataTableWithoutFragment';
import { DataTableVariant } from '../../../../components/dataGrid/dataTableTypes';
import ViewAllButton from '../../../../components/common/button/ViewAllButton';
import { v4 as uuid } from 'uuid';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { Filter, FilterGroup, StixCoreObjectOrStixRelationshipLastContainersQuery } from './__generated__/StixCoreObjectOrStixRelationshipLastContainersQuery.graphql';

const ROW_HEIGHT = 50;

const stixCoreObjectOrStixRelationshipLastContainersQuery = graphql`
  query StixCoreObjectOrStixRelationshipLastContainersQuery(
    $first: Int
    $orderBy: ContainersOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    containers(
      first: $first
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) {
      pageInfo {
        globalCount
      }
      edges {
        node {
          id
          created
          workflowEnabled
          entity_type
          status {
            id
            order
            template {
              name
              color
            }
          }
          creators {
            id
            name
          }
          ... on Note {
            attribute_abstract
            content
            created
          }
          ... on Opinion {
            opinion
            created
          }
          ... on ObservedData {
            name
            first_observed
            last_observed
          }
          ... on Report {
            name
          }
          ... on Grouping {
            name
            created
          }
          ... on Case {
            name
            created
          }
          ... on Task {
            name
          }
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
          objectLabel {
            id
            value
            color
          }
          ... on ObservedData {
            name
            objects(first: 1) {
              edges {
                node {
                  ... on StixCoreObject {
                    id
                    entity_type
                    parent_types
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
                  ... on AttackPattern {
                    name
                    description
                    x_mitre_id
                  }
                  ... on Campaign {
                    name
                    description
                    first_seen
                    last_seen
                  }
                  ... on Note {
                    attribute_abstract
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
                    description
                  }
                  ... on CourseOfAction {
                    name
                    description
                  }
                  ... on Individual {
                    name
                    description
                  }
                  ... on Organization {
                    name
                    description
                  }
                  ... on Sector {
                    name
                    description
                  }
                  ... on System {
                    name
                    description
                  }
                  ... on Indicator {
                    name
                    description
                    valid_from
                  }
                  ... on Infrastructure {
                    name
                    description
                  }
                  ... on IntrusionSet {
                    name
                    description
                    first_seen
                    last_seen
                  }
                  ... on Position {
                    name
                    description
                  }
                  ... on City {
                    name
                    description
                  }
                  ... on AdministrativeArea {
                    name
                    description
                  }
                  ... on Country {
                    name
                    description
                  }
                  ... on Region {
                    name
                    description
                  }
                  ... on Malware {
                    name
                    description
                    first_seen
                    last_seen
                  }
                  ... on ThreatActor {
                    name
                    description
                    first_seen
                    last_seen
                  }
                  ... on Tool {
                    name
                    description
                  }
                  ... on Vulnerability {
                    name
                    description
                  }
                  ... on Incident {
                    name
                    description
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
                  ... on Task {
                    name
                  }
                  ... on StixCyberObservable {
                    observable_value
                    x_opencti_description
                  }
                }
              }
            }
          }
        }
      }
    }
  }
`;

const dataColumns = {
  entity_type: { percentWidth: 15 },
  name: { percentWidth: 35 },
  createdBy: { percentWidth: 20 },
  created: { percentWidth: 15 },
  objectMarking: { percentWidth: 15 },
};

interface LastContainersTableProps {
  queryRef: PreloadedQuery<StixCoreObjectOrStixRelationshipLastContainersQuery>;
  storageKey: string;
  // Page listing every container, behind the "View all" button
  viewAllLink: string;
}

const LastContainersTable = ({ queryRef, storageKey, viewAllLink }: LastContainersTableProps) => {
  const { t_i18n } = useFormatter();
  const [ref, setRef] = useState<HTMLDivElement | undefined>();
  const data = usePreloadedQuery(stixCoreObjectOrStixRelationshipLastContainersQuery, queryRef);
  const containers = (data.containers?.edges ?? []).map((edge) => edge.node);
  const totalCount = data.containers?.pageInfo.globalCount ?? containers.length;
  if (containers.length === 0) {
    return (
      <div
        style={{
          display: 'table',
          height: '100%',
          width: '100%',
          paddingTop: 15,
          paddingBottom: 15,
        }}
      >
        <span
          style={{
            display: 'table-cell',
            verticalAlign: 'middle',
            textAlign: 'center',
          }}
        >
          {t_i18n('No containers about this entity.')}
        </span>
      </div>
    );
  }
  return (
    <>
      <div
        style={{ height: containers.length * ROW_HEIGHT }}
        ref={(r) => setRef(r ?? undefined)}
      >
        <DataTableWithoutFragment
          dataColumns={dataColumns}
          data={containers}
          globalCount={containers.length}
          rootRef={ref}
          storageKey={storageKey}
          hideHeaders
          variant={DataTableVariant.inline}
        />
      </div>
      <ViewAllButton
        to={viewAllLink}
        totalCount={totalCount}
        sx={{ display: 'flex', mx: 'auto', mt: 1 }}
      />
    </>
  );
};

interface StixCoreObjectOrStixRelationshipLastContainersProps {
  stixCoreObjectOrStixRelationshipId?: string | null;
  authorId?: string | null;
  // The id is the one of a relationship or a sighting, which have no Analyses tab
  isRelationship?: boolean;
  // False when the entity has no Analyses tab
  hasAnalysesTab?: boolean;
}

const CONTAINER_TYPES = ['Report', 'Case', 'Observed-Data', 'Grouping', 'Task'];

const StixCoreObjectOrStixRelationshipLastContainers = ({
  stixCoreObjectOrStixRelationshipId = null,
  authorId = null,
  isRelationship = false,
  hasAnalysesTab = true,
}: StixCoreObjectOrStixRelationshipLastContainersProps) => {
  const { t_i18n } = useFormatter();
  const { pathname } = useLocation();
  const STORAGE_KEY = `last-containers-${authorId ?? stixCoreObjectOrStixRelationshipId}`;

  const filtersContent: Filter[] = [
    {
      key: ['entity_type'],
      values: CONTAINER_TYPES,
    },
  ];
  if (authorId) {
    filtersContent.push({ key: ['createdBy'], values: [authorId] });
  }
  if (stixCoreObjectOrStixRelationshipId) {
    filtersContent.push({
      key: ['objects'],
      values: [stixCoreObjectOrStixRelationshipId],
    });
  }
  const filters: FilterGroup = {
    mode: 'and',
    filters: filtersContent,
    filterGroups: [],
  };
  // The Analyses tab of an entity lists the containers about it, narrowed to the types of the card (it would otherwise
  // list the notes too). For the containers authored by an entity, about a relationship, or about an entity without
  // Analyses tab, the entities list is opened with the same filters as the card.
  // Same format as the "View all entities created by user" button: explicit operator and mode, and an id per filter
  const toUrlFilters = (urlFilters: Filter[]) => encodeURIComponent(JSON.stringify({
    mode: 'and',
    filterGroups: [],
    filters: urlFilters.map((filter) => ({
      key: Array.isArray(filter.key) ? filter.key[0] : filter.key,
      values: filter.values,
      operator: 'eq',
      mode: 'or',
      id: uuid(), // because filters in the URL
    })),
  }));
  const viewAllLink = authorId || isRelationship || !hasAnalysesTab
    ? `/dashboard/data/entities?filters=${toUrlFilters(filtersContent)}`
    : `${pathname.replace(/\/(overview)?\/?$/, '')}/analyses?filters=${toUrlFilters([filtersContent[0]])}`;
  const queryRef = useQueryLoading<StixCoreObjectOrStixRelationshipLastContainersQuery>(
    stixCoreObjectOrStixRelationshipLastContainersQuery,
    {
      first: 8,
      orderBy: 'created',
      orderMode: 'desc',
      filters,
    },
  );
  const loader = <Loader variant={LoaderVariant.inElement} />;
  return (
    <Card
      padding="horizontal"
      title={authorId
        ? t_i18n('Latest containers authored by this entity')
        : t_i18n('Latest containers about the object')
      }
    >
      {queryRef ? (
        <Suspense fallback={loader}>
          <LastContainersTable queryRef={queryRef} storageKey={STORAGE_KEY} viewAllLink={viewAllLink} />
        </Suspense>
      ) : loader}
    </Card>
  );
};

export default StixCoreObjectOrStixRelationshipLastContainers;
