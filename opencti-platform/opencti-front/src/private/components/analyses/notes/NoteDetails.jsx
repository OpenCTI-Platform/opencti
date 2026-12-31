import React, { Component } from 'react';
import * as PropTypes from 'prop-types';
import { createFragmentContainer, graphql } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Card from '@common/card/Card';
import inject18n from '../../../../components/i18n';
import ItemLikelihood from '../../../../components/ItemLikelihood';
import ItemOpenVocabList from '../../../../components/ItemOpenVocabList';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import Label from '../../../../components/common/label/Label';
import { resolveNoteEmbeddedImageUrl } from './note-utils';

class NoteDetailsComponent extends Component {
  render() {
    const { t, note } = this.props;
    const noteImageResolver = (url) => resolveNoteEmbeddedImageUrl(url, note.id);

    return (
      <div style={{ height: '100%' }}>
        <Card title={t('Entity details')}>
          <Grid container={true} spacing={3}>
            <Grid size={9}>
              <Label>
                {t('Abstract')}
              </Label>
              <MarkdownDisplay
                content={note.attribute_abstract}
                remarkGfmPlugin={true}
                resolveImageUrl={noteImageResolver}
              />
              <Label
                sx={{ marginTop: 2 }}
              >
                {t('Content')}
              </Label>
              <MarkdownDisplay
                content={note.content}
                remarkGfmPlugin={true}
                commonmark={true}
                resolveImageUrl={noteImageResolver}
              />
            </Grid>
            <Grid size={3}>
              <Label>
                {t('Note types')}
              </Label>
              <ItemOpenVocabList type="note_types_ov" values={note.note_types} />
              <Label
                sx={{ marginTop: 2 }}
              >
                {t('Likelihood')}
              </Label>
              <ItemLikelihood likelihood={note.likelihood} />
            </Grid>
            <CustomFieldValuesDisplay entityType={note.entity_type} values={note.customFieldValues ?? []} />
          </Grid>
        </Card>
      </div>
    );
  }
}

NoteDetailsComponent.propTypes = {
  note: PropTypes.object,
  t: PropTypes.func,
  fld: PropTypes.func,
};

const NoteDetails = createFragmentContainer(NoteDetailsComponent, {
  note: graphql`
    fragment NoteDetails_note on Note {
      id
      entity_type
      customFieldValues {
        ...CustomFieldValuesDisplay_values @relay(mask: false)
      }
      attribute_abstract
      content
      note_types
      likelihood
    }
  `,
});

export default inject18n(NoteDetails);
