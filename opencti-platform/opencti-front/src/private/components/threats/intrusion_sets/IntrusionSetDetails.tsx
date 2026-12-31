import React from 'react';
import { graphql, createFragmentContainer } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import { IntrusionSetDetails_intrusionSet$data } from '@components/threats/intrusion_sets/__generated__/IntrusionSetDetails_intrusionSet.graphql';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import { useFormatter } from '../../../../components/i18n';
import IntrusionSetLocations from './IntrusionSetLocations';
import ItemOpenVocab from '../../../../components/ItemOpenVocab';
import ItemOpenVocabList from '../../../../components/ItemOpenVocabList';
import ItemScore from '../../../../components/ItemScore';
import ImageCarousel, { ImagesData } from '../../../../components/ImageCarousel';
import FieldOrEmpty from '../../../../components/FieldOrEmpty';
import TextList from '../../../../components/common/text/TextList';
import Card from '../../../../components/common/card/Card';
import Label from '../../../../components/common/label/Label';

type IntrusionSetDetailsProps = {
  intrusionSet: IntrusionSetDetails_intrusionSet$data;
};

const IntrusionSetDetailsComponent = ({ intrusionSet }: IntrusionSetDetailsProps) => {
  const { t_i18n, fldt } = useFormatter();

  const imagesCarousel: { images: ImagesData } = {
    images: {
      edges: (intrusionSet.images?.edges ?? []).filter((n) => n?.node?.metaData?.inCarousel),
    } as ImagesData,
  };

  const hasImages = intrusionSet.images?.edges && intrusionSet.images.edges.filter((n) => (
    n?.node?.metaData?.inCarousel
  )).length > 0;

  return (
    <div style={{ height: '100%' }}>
      <Card title={t_i18n('Details')}>
        <Grid container spacing={2}>
          <Grid size={12}>
            <Label>
              {t_i18n('Description')}
            </Label>
            <ExpandableMarkdown
              source={intrusionSet.description}
              limit={hasImages ? 400 : 600}
            />
          </Grid>
          {hasImages && (
            <Grid size={4}>
              <ImageCarousel data={imagesCarousel} />
            </Grid>
          )}
          <Grid size={hasImages ? 8 : 12}>
            <IntrusionSetLocations intrusionSet={intrusionSet} />
            <Label
              sx={{ marginTop: 2 }}
            >
              {t_i18n('First seen')}
            </Label>
            {fldt(intrusionSet.first_seen)}
            <Label
              sx={{ marginTop: 2 }}
            >
              {t_i18n('Last seen')}
            </Label>
            {fldt(intrusionSet.last_seen)}
          </Grid>
        </Grid>
        <Grid
          container
          spacing={2}
          sx={{
            mt: 2,
          }}
        >
          <Grid size={6}>
            <Label>
              {t_i18n('Resource level')}
            </Label>
            <FieldOrEmpty source={intrusionSet.resource_level}>
              <ItemOpenVocab
                type="attack-resource-level-ov"
                value={intrusionSet.resource_level}
              />
            </FieldOrEmpty>
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Score')}
            </Label>
            <ItemScore score={intrusionSet.x_opencti_score} />
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Primary motivation')}
            </Label>
            <FieldOrEmpty source={intrusionSet.primary_motivation}>
              <ItemOpenVocab
                type="attack-motivation-ov"
                value={intrusionSet.primary_motivation}
              />
            </FieldOrEmpty>
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Goals')}
            </Label>
            <TextList
              list={intrusionSet.goals}
            />
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Secondary motivations')}
            </Label>
            <ItemOpenVocabList type="attack_motivation_ov" values={intrusionSet.secondary_motivations} />
          </Grid>
          <CustomFieldValuesDisplay entityType={intrusionSet.entity_type} values={intrusionSet.customFieldValues ?? []} />
        </Grid>
      </Card>
    </div>
  );
};

const IntrusionSetDetails = createFragmentContainer(
  IntrusionSetDetailsComponent,
  {
    intrusionSet: graphql`
      fragment IntrusionSetDetails_intrusionSet on IntrusionSet {
        id
        entity_type
        customFieldValues {
          ...CustomFieldValuesDisplay_values @relay(mask: false)
        }
        first_seen
        last_seen
        description
        resource_level
        x_opencti_score
        primary_motivation
        secondary_motivations
        goals
        images: importFiles(prefixMimeType: "image/") {
          edges {
            node {
              id
              name
              metaData {
                mimetype
                order
                inCarousel
                description
              }
            }
          }
        }
        ...IntrusionSetLocations_intrusionSet
      }
    `,
  },
);

export default IntrusionSetDetails;
