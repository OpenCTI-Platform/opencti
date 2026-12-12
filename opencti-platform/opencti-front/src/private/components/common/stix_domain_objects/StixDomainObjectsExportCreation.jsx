import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import DialogActions from '@mui/material/DialogActions';
import Slide from '@mui/material/Slide';
import Typography from '@mui/material/Typography';
import { Field, Form, Formik } from 'formik';
import * as PropTypes from 'prop-types';
import { filter, flatten, fromPairs, includes, map, uniq, zip } from 'ramda';
import React, { Component } from 'react';
import { graphql } from 'react-relay';
import * as Yup from 'yup';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import inject18n from '../../../../components/i18n';
import { commitMutation, MESSAGING$ } from '../../../../relay/environment';
import { ExportContext } from '../../../../utils/ExportContextProvider';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import { CONTENT_MAX_MARKINGS_HELPERTEXT, CONTENT_MAX_MARKINGS_TITLE } from '../files/FileManager';
import ObjectMarkingField from '../form/ObjectMarkingField';
import GenerateExportTitle from '../GenerateExportTitle';

const Transition = React.forwardRef((props, ref) => (
  <Slide direction="up" ref={ref} {...props} />
));
Transition.displayName = 'TransitionSlide';

export const StixDomainObjectsExportCreationMutation = graphql`
  mutation StixDomainObjectsExportCreationMutation(
    $format: String!
    $exportType: String!
    $contentMaxMarkings: [String]
    $fileMarkings: [String]
    $exportContext: ExportContext
    $search: String
    $orderBy: StixDomainObjectsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $relationship_type: [String]
    $selectedIds: [String]
  ) {
    stixDomainObjectsExportAsk(
      format: $format
      exportType: $exportType
      contentMaxMarkings: $contentMaxMarkings
      fileMarkings: $fileMarkings
      exportContext: $exportContext
      search: $search
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      relationship_type: $relationship_type
      selectedIds: $selectedIds
    ) {
      id
    }
  }
`;

const exportValidation = (t) => Yup.object().shape({
  format: Yup.string().required(t('This field is required')),
  type: Yup.string().required(t('This field is required')),
});

export const scopesConn = (exportConnectors) => {
  const scopes = uniq(flatten(exportConnectors.map((c) => c.connector_scope)));
  const connectors = scopes.map((s) => {
    const filteredConnectors = filter(
      (e) => includes(s, e.connector_scope),
      exportConnectors,
    );
    return map(
      (x) => ({ data: { name: x.name, active: x.active } }),
      filteredConnectors,
    );
  });
  const zipped = zip(scopes, connectors);
  return fromPairs(zipped);
};

class StixDomainObjectsExportCreation extends Component {
  constructor(props) {
    super(props);
    this.state = { selectedContentMaxMarkingsIds: [] };
  }

  handleSelectedContentMaxMarkingsChange(values) {
    this.setState({ selectedContentMaxMarkingsIds: values.map(({ value }) => value) });
  }

  onSubmit(selectedIds, values, { setSubmitting, resetForm }) {
    const { paginationOptions, exportContext } = this.props;

    const contentMaxMarkings = values.contentMaxMarkings.map(({ value }) => value);
    const fileMarkings = values.fileMarkings.map(({ value }) => value);

    // The labels of the visible columns only describe the "Current view" in this dialog.
    const { visible_columns_labels: _, ...updatedExportContext } = exportContext ?? {};
    // Only forward visible_columns for a "Current view" CSV export. The column
    // selector is hidden for other formats, so clear it otherwise (including
    // after the format is switched away from CSV) to avoid sending a stale
    // hidden-field value to the export connector.
    if (values.columns !== 'view' || values.format !== 'text/csv') {
      updatedExportContext.visible_columns = undefined;
    }

    commitMutation({
      mutation: StixDomainObjectsExportCreationMutation,
      variables: {
        format: values.format,
        exportType: values.type,
        contentMaxMarkings,
        fileMarkings,
        exportContext: updatedExportContext,
        ...paginationOptions,
        selectedIds,
      },
      onCompleted: () => {
        setSubmitting(false);
        resetForm();
        if (this.props.onExportAsk) this.props.onExportAsk();
        this.handleClose();
        MESSAGING$.notifySuccess('Export successfully started');
      },
    });
  }

  render() {
    const { t, exportScopes, isExportActive } = this.props;
    const availableFormat = exportScopes;
    const visibleColumnExportEnabledFormats = ['text/csv'];

    return (
      <ExportContext.Consumer>
        {({ selectedIds }) => {
          return (
            <Formik
              enableReinitialize={true}
              initialValues={{
                format: '',
                type: 'simple',
                maxMarkingDefinition: 'none',
                contentMaxMarkings: [],
                fileMarkings: [],
                columns: 'all',
              }}
              validationSchema={exportValidation(t)}
              onSubmit={this.onSubmit.bind(this, selectedIds)}
              onReset={() => this.props.onClose()}
            >
              {({ submitForm, resetForm, isSubmitting, setFieldValue, values }) => (
                <Form>
                  <Dialog
                    open={this.props.open}
                    onClose={this.props.onClose}
                    data-testid="StixDomainObjectsExportCreationDialog"
                    title={<GenerateExportTitle />}
                  >
                    <Field
                      component={SelectFieldFds}
                      variant="outlined"
                      name="format"
                      label={t('Export format')}
                      fullWidth={true}
                      containerstyle={{ width: '100%' }}
                    >
                      {availableFormat.map((value, i) => (
                        <SelectItem
                          key={i}
                          value={value}
                          disabled={!isExportActive(value)}
                        >
                          {value}
                        </SelectItem>
                      ))}
                    </Field>
                    <Field
                      component={SelectFieldFds}
                      variant="outlined"
                      name="type"
                      label={t('Export type')}
                      fullWidth={true}
                      containerstyle={fieldSpacingContainerStyle}
                    >
                      <SelectItem value="simple">
                        {t('Simple export (just the entity)')}
                      </SelectItem>
                      <SelectItem value="full">
                        {t(
                          'Full export (entity and first neighbours)',
                        )}
                      </SelectItem>
                    </Field>
                    <ObjectMarkingField
                      name="contentMaxMarkings"
                      label={t(CONTENT_MAX_MARKINGS_TITLE)}
                      onChange={(_, values) => this.handleSelectedContentMaxMarkingsChange(values)}
                      style={fieldSpacingContainerStyle}
                      setFieldValue={setFieldValue}
                      limitToMaxSharing
                      helpertext={t(CONTENT_MAX_MARKINGS_HELPERTEXT)}
                    />
                    <ObjectMarkingField
                      name="fileMarkings"
                      label={t('File marking definition levels')}
                      filterTargetIds={this.state.selectedContentMaxMarkingsIds}
                      style={fieldSpacingContainerStyle}
                      setFieldValue={setFieldValue}
                    />
                    {visibleColumnExportEnabledFormats.includes(values.format)
                      ? (
                          <Field
                            component={SelectFieldFds}
                            variant="outlined"
                            name="columns"
                            label={t('Choose column to export')}
                            fullWidth={true}
                            containerstyle={fieldSpacingContainerStyle}
                          >
                            <SelectItem value="all">
                              {t('All attributes')}
                            </SelectItem>
                            <SelectItem value="view">
                              {t('Current view')}
                            </SelectItem>
                          </Field>
                        ) : undefined}
                    {visibleColumnExportEnabledFormats.includes(values.format)
                      && values.columns === 'view'
                      && (this.props.exportContext?.visible_columns_labels ?? []).length > 0 && (
                      <Typography variant="caption" color="textSecondary" component="p" sx={{ marginTop: 1 }}>
                        {`${t('{count} columns, in the displayed order: {columns}.', { values: { count: this.props.exportContext.visible_columns_labels.length, columns: this.props.exportContext.visible_columns_labels.join(', ') } })} ${t('Choose "All attributes" to export every attribute.')}`}
                      </Typography>
                    )}
                    <DialogActions>
                      <Button
                        variant="secondary"
                        onClick={() => {
                          this.props.onClose();
                          resetForm();
                        }}
                        disabled={isSubmitting}
                      >
                        {t('Cancel')}
                      </Button>
                      <Button
                        onClick={submitForm}
                        disabled={isSubmitting}
                      >
                        {t('Create')}
                      </Button>
                    </DialogActions>
                  </Dialog>
                </Form>
              )}
            </Formik>
          );
        }}
      </ExportContext.Consumer>
    );
  }
}

StixDomainObjectsExportCreation.propTypes = {
  t: PropTypes.func,
  data: PropTypes.object,
  exportContext: PropTypes.object,
  paginationOptions: PropTypes.object,
  onExportAsk: PropTypes.func,
  open: PropTypes.bool,
};

export default inject18n(StixDomainObjectsExportCreation);
