import React, { useState } from 'react';
import { graphql } from 'react-relay';
import Card from '@common/card/Card';
import { QueryRenderer } from '../../../../relay/environment';
import { useFormatter } from '../../../../components/i18n';
import DataTableWithoutFragment from '../../../../components/dataGrid/DataTableWithoutFragment';
import { DataTableVariant } from '../../../../components/dataGrid/dataTableTypes';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { StixCoreObjectOrStixRelationshipLastContainersQuery$data } from './__generated__/StixCoreObjectOrStixRelationshipLastContainersQuery.graphql';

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

interface StixCoreObjectOrStixRelationshipLastContainersProps {
  stixCoreObjectOrStixRelationshipId?: string | null;
  authorId?: string | null;
}

const StixCoreObjectOrStixRelationshipLastContainers = ({
  stixCoreObjectOrStixRelationshipId = null,
  authorId = null,
}: StixCoreObjectOrStixRelationshipLastContainersProps) => {
  const { t_i18n } = useFormatter();
  const [ref, setRef] = useState<HTMLDivElement | undefined>();
  const STORAGE_KEY = `last-containers-${authorId ?? stixCoreObjectOrStixRelationshipId}`;
  const dataColumns = {
    entity_type: { percentWidth: 15 },
    name: { percentWidth: 35 },
    createdBy: { percentWidth: 20 },
    created: { percentWidth: 15 },
    objectMarking: { percentWidth: 15 },
  };

  const filtersContent: Filter[] = [
    {
      key: 'entity_type',
      values: ['Report', 'Case', 'Observed-Data', 'Grouping', 'Task'],
    },
  ];
  if (authorId) {
    filtersContent.push({ key: 'createdBy', values: [authorId] });
  }
  if (stixCoreObjectOrStixRelationshipId) {
    filtersContent.push({
      key: 'objects',
      values: [stixCoreObjectOrStixRelationshipId],
    });
  }
  const filters: FilterGroup = {
    mode: 'and',
    filters: filtersContent,
    filterGroups: [],
  };
  return (
    <Card
      padding="horizontal"
      title={authorId
        ? t_i18n('Latest containers authored by this entity')
        : t_i18n('Latest containers about the object')
      }
    >
      <QueryRenderer
        query={stixCoreObjectOrStixRelationshipLastContainersQuery}
        variables={{
          first: 8,
          orderBy: 'created',
          orderMode: 'desc',
          filters,
        }}
        render={({ props: renderProps }: { props: StixCoreObjectOrStixRelationshipLastContainersQuery$data | null }) => {
          if (!renderProps) {
            return <Loader variant={LoaderVariant.inElement} />;
          }
          const containers = (renderProps.containers?.edges ?? []).map((edge) => edge.node);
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
            <div
              style={{ height: containers.length * ROW_HEIGHT }}
              ref={(r) => setRef(r ?? undefined)}
            >
              <DataTableWithoutFragment
                dataColumns={dataColumns}
                data={containers}
                globalCount={containers.length}
                rootRef={ref}
                storageKey={STORAGE_KEY}
                hideHeaders
                variant={DataTableVariant.inline}
              />
            </div>
          );
        }}
      />
    </Card>
  );
};

export default StixCoreObjectOrStixRelationshipLastContainers;
