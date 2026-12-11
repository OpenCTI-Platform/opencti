import React, { useEffect, useRef, useState } from 'react';
import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Divider from '@mui/material/Divider';
import Card from '@common/card/Card';
import RelatedContainers from '../../common/containers/related_containers/RelatedContainers';
import StixRelationshipsHorizontalBars from '../../common/stix_relationships/StixRelationshipsHorizontalBars';
import { useFormatter } from '../../../../components/i18n';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import FieldOrEmpty from '../../../../components/FieldOrEmpty';
import { emptyFilterGroup } from '../../../../utils/filters/filtersUtils';
import Label from '../../../../components/common/label/Label';
import Tag from '@common/tag/Tag';
import { Stack } from '@mui/material';
import { ShortIdDetailsField } from '@components/common/short_id/ShortId';

const ReportDetailsFragment = graphql`
  fragment ReportDetails_report on Report {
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
    published
    report_types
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
`;

const ReportDetails = ({ report }) => {
  const { t_i18n, fldt } = useFormatter();
  const [height, setHeight] = useState(0);
  const ref = useRef(null);
  const reportData = useFragment(ReportDetailsFragment, report);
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
            values: [reportData.id],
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
    <div style={{ height: '100%' }} data-testid="report-overview">
      <Card title={t_i18n('Entity details')}>
        <Grid container={true} spacing={3}>
          <ShortIdDetailsField entity={reportData} />
          <Grid size={12}>
            <Label>{t_i18n('Description')}</Label>
            <ExpandableMarkdown source={reportData.description} limit={400} />
          </Grid>
          <Grid ref={ref} size={6}>
            <Label>{t_i18n('Report types')}</Label>
            <FieldOrEmpty source={reportData.report_types}>
              <Stack
                direction="row"
                sx={{
                  flexWrap: 'wrap',
                  gap: 1,
                }}
              >
                {reportData.report_types?.map((reportType) => (
                  <Tag
                    key={reportType}
                    label={reportType}
                  />
                ))}
              </Stack>
            </FieldOrEmpty>
            <Label sx={{ mt: 2 }}>{t_i18n('Publication date')}</Label>
            {fldt(reportData.published)}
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
          <CustomFieldValuesDisplay entityType={reportData.entity_type} values={reportData.customFieldValues ?? []} />
        </Grid>
        <Divider sx={{ marginTop: 3 }} />
        <RelatedContainers
          relatedContainers={reportData.relatedContainers}
          containerId={reportData.id}
          entityType={reportData.entity_type}
        />
      </Card>
    </div>
  );
};

export default ReportDetails;
