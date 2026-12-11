import React, { useState, useRef, useEffect } from 'react';
import * as PropTypes from 'prop-types';
import { graphql, createFragmentContainer } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Divider from '@mui/material/Divider';
import Card from '@common/card/Card';
import RelatedContainers from '../../common/containers/related_containers/RelatedContainers';
import StixRelationshipsHorizontalBars from '../../common/stix_relationships/StixRelationshipsHorizontalBars';
import { useFormatter } from '../../../../components/i18n';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import { emptyFilterGroup } from '../../../../utils/filters/filtersUtils';
import Label from '../../../../components/common/label/Label';
import Tag from '@common/tag/Tag';
import { ShortIdDetailsField } from '@components/common/short_id/ShortId';

const GroupingDetailsComponent = (props) => {
  const { t_i18n } = useFormatter();
  const { grouping } = props;
  const [height, setHeight] = useState(0);
  const ref = useRef(null);
  useEffect(() => {
    setHeight(ref.current.clientHeight);
  });

  const entitiesDistributionDataSelection = [
    {
      label: '',
      attribute: 'entity_type',
      date_attribute: 'first_seen',
      perspective: 'relationships',
      isTo: true,
      filters: {
        mode: 'and',
        filters: [
          {
            key: 'fromId',
            values: [grouping.id],
            operator: 'eq',
            mode: 'or',
          },
          {
            key: 'relationship_type',
            values: [
              'object',
            ],
            operator: 'eq',
            mode: 'or',
          },
          {
            key: 'toTypes',
            values: ['Stix-Core-Object'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [],
      },
      dynamicFrom: emptyFilterGroup,
      dynamicTo: emptyFilterGroup,
    },
  ];

  return (
    <div style={{ height: '100%' }}>
      <Card title={t_i18n('Entity details')}>
        <Grid container={true} spacing={3}>
          <ShortIdDetailsField entity={grouping} />
          <Grid size={12}>
            <Label>
              {t_i18n('Description')}
            </Label>
            <ExpandableMarkdown source={grouping.description} limit={400} />
          </Grid>
          <Grid ref={ref} size={6}>
            <Label>
              {t_i18n('Context')}
            </Label>
            <Tag label={grouping.context} />
          </Grid>
          <Grid style={{ minHeight: 200, maxHeight: height }} size={6}>
            <StixRelationshipsHorizontalBars
              config={{
                startDate: null,
                endDate: null,
              }}
              dataSelection={entitiesDistributionDataSelection}
              parameters={{ title: t_i18n('Entities distribution') }}
              variant="inEntity"
            />
          </Grid>
          <CustomFieldValuesDisplay entityType={grouping.entity_type} values={grouping.customFieldValues ?? []} />
        </Grid>
        <Divider sx={{ marginTop: 3 }} />
        <RelatedContainers
          relatedContainers={grouping.relatedContainers}
          containerId={grouping.id}
          entityType={grouping.entity_type}
        />
      </Card>
    </div>
  );
};

GroupingDetailsComponent.propTypes = {
  grouping: PropTypes.object,
  classes: PropTypes.object,
  t: PropTypes.func,
  fld: PropTypes.func,
};

const GroupingDetails = createFragmentContainer(GroupingDetailsComponent, {
  grouping: graphql`
    fragment GroupingDetails_grouping on Grouping {
      id
      customFieldValues {
        ...CustomFieldValuesDisplay_values @relay(mask: false)
      }
      entity_type
      x_opencti_short_id
      draftVersion {
        draft_id
        draft_operation
      }
      context
      description
      relatedContainers(
        first: 10
        orderBy: modified
        orderMode: desc
        types: ["Case", "Report", "Grouping"]
        viaTypes: ["Indicator", "Stix-Cyber-Observable"]
      ) {
        ...RelatedContainersFragment_container_connection
      }
    }
`,
});

export default GroupingDetails;
