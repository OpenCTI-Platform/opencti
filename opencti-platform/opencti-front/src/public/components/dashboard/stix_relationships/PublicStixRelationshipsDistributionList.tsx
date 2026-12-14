import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import React from 'react';
import { useFormatter } from '../../../../components/i18n';
import WidgetDistributionList from '../../../../components/dashboard/WidgetDistributionList';
import WidgetNoData from '../../../../components/dashboard/WidgetNoData';
import type { PublicWidgetContainerProps } from '../PublicWidgetContainerProps';
import usePublicDashboardViz from '../usePublicDashboardViz';
import WidgetContainer from '../../../../components/dashboard/WidgetContainer';
import { PublicStixRelationshipsDistributionListQuery } from './__generated__/PublicStixRelationshipsDistributionListQuery.graphql';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import useDistributionGraphData from '../../../../utils/hooks/useDistributionGraphData';
import type { Widget } from '../../../../utils/widget/widget';

const publicStixRelationshipsDistributionListQuery = graphql`
  query PublicStixRelationshipsDistributionListQuery(
    $startDate: DateTime
    $endDate: DateTime
    $uriKey: String!
    $widgetId : String!
  ) {
    publicStixRelationshipsDistribution(
      startDate: $startDate
      endDate: $endDate
      uriKey: $uriKey
      widgetId : $widgetId
    ) {
      label
      value
      entity {
        ... on BasicObject {
          id
          entity_type
        }
        ... on BasicRelationship {
          id
          entity_type
        }
        ... on StixObject {
          representative {
            main
          }
        }
        
        # internal objects
        ... on Creator {
          name
        }
        ... on Group {
          name
        }
      }
    }
  }
`;

interface PublicStixRelationshipsDistributionListComponentProps {
  dataSelection: Widget['dataSelection'];
  queryRef: PreloadedQuery<PublicStixRelationshipsDistributionListQuery>;
}

const PublicStixRelationshipsDistributionListComponent = ({
  dataSelection,
  queryRef,
}: PublicStixRelationshipsDistributionListComponentProps) => {
  const { publicStixRelationshipsDistribution } = usePreloadedQuery(
    publicStixRelationshipsDistributionListQuery,
    queryRef,
  );

  const { t_i18n } = useFormatter();
  const { buildWidgetValueColors, isDashboardColors } = useDistributionGraphData();

  if (publicStixRelationshipsDistribution && publicStixRelationshipsDistribution.length > 0) {
    const finalField = dataSelection[0].attribute || 'entity_type';
    // TAS-1466: same color as the value has in every other widget (own › vocabulary › palette, never the rank)
    const valueColors = isDashboardColors ? buildWidgetValueColors(publicStixRelationshipsDistribution, finalField) : [];
    const data = publicStixRelationshipsDistribution.flatMap((o, index) => {
      if (!o) return [];
      return {
        label: finalField.endsWith('_id')
          ? getMainRepresentative(o.entity, t_i18n('Restricted'))
          : o.label,
        value: o.value,
        color: isDashboardColors ? valueColors[index] : undefined,
        id: o.entity?.id ?? null,
        type: o.entity?.entity_type ?? o.label,
      };
    });
    return <WidgetDistributionList data={data} publicWidget />;
  }
  return <WidgetNoData />;
};

const PublicStixRelationshipsDistributionList = ({
  uriKey,
  widget,
  startDate,
  endDate,
  title,
}: PublicWidgetContainerProps) => {
  const { t_i18n } = useFormatter();
  const { id, parameters, dataSelection } = widget;
  const queryRef = usePublicDashboardViz<PublicStixRelationshipsDistributionListQuery>(
    publicStixRelationshipsDistributionListQuery,
    {
      uriKey,
      widgetId: id,
      startDate,
      endDate,
    },
  );

  return (
    <WidgetContainer
      title={parameters?.title ?? title ?? t_i18n('Entities number')}
    >
      {queryRef ? (
        <React.Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
          <PublicStixRelationshipsDistributionListComponent
            queryRef={queryRef}
            dataSelection={dataSelection}
          />
        </React.Suspense>
      ) : (
        <Loader variant={LoaderVariant.inElement} />
      )}
    </WidgetContainer>
  );
};

export default PublicStixRelationshipsDistributionList;
