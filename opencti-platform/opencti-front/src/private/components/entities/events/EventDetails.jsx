import React, { Component } from 'react';
import PropTypes from 'prop-types';
import { compose } from 'ramda';
import { createFragmentContainer, graphql } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Card from '@common/card/Card';
import inject18n from '../../../../components/i18n';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import ItemOpenVocabList from '../../../../components/ItemOpenVocabList';
import ItemScore from '../../../../components/ItemScore';
import Label from '../../../../components/common/label/Label';

class EventDetailsComponent extends Component {
  render() {
    const { fldt, t, event } = this.props;
    return (
      <div style={{ height: '100%' }}>
        <Card title={t('Details')}>
          <Grid container={true} spacing={2}>
            <Grid size={12}>
              <Label>
                {t('Description')}
              </Label>
              <ExpandableMarkdown source={event.description} limit={400} />
            </Grid>
            <Grid size={6}>
              <Label>
                {t('Event types')}
              </Label>
              <ItemOpenVocabList type="event_type_ov" values={event.event_types} />
            </Grid>
            <Grid size={6}>
              <Label>
                {t('Start date')}
              </Label>
              {fldt(event.start_time)}
              <Label
                sx={{ marginTop: 2 }}
              >
                {t('End date')}
              </Label>
              {fldt(event.stop_time)}
              <Label
                sx={{ marginTop: 2 }}
              >
                {t('Score')}
              </Label>
              <ItemScore score={event.x_opencti_score} />
            </Grid>
            <CustomFieldValuesDisplay entityType={event.entity_type} values={event.customFieldValues ?? []} />
          </Grid>
        </Card>
      </div>
    );
  }
}

EventDetailsComponent.propTypes = {
  event: PropTypes.object,
  t: PropTypes.func,
  fldt: PropTypes.func,
};

const EventDetails = createFragmentContainer(EventDetailsComponent, {
  event: graphql`
    fragment EventDetails_event on Event {
      id
      entity_type
      customFieldValues {
        ...CustomFieldValuesDisplay_values @relay(mask: false)
      }
      description
      event_types
      start_time
      stop_time
      x_opencti_score
    }
  `,
});

export default compose(inject18n)(EventDetails);
