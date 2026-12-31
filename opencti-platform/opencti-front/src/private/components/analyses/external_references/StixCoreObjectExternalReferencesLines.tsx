import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { FileLine_file$data } from '@components/common/files/__generated__/FileLine_file.graphql';
import { CsvMapperFieldOption } from '@components/common/form/CsvMapperField';
import ObjectMarkingField from '@components/common/form/ObjectMarkingField';
import ManageImportConnectorMessage from '@components/data/import/ManageImportConnectorMessage';
import DialogActions from '@mui/material/DialogActions';
import { Field, Form, Formik } from 'formik';
import { FormikConfig } from 'formik/dist/types';
import { includes } from 'ramda';
import React, { useState } from 'react';
import { graphql, PreloadedQuery, usePaginationFragment, usePreloadedQuery } from 'react-relay';
import * as Yup from 'yup';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import { useFormatter } from '../../../../components/i18n';
import { commitMutation, MESSAGING$ } from '../../../../relay/environment';
import { resolveHasUserChoiceParsedCsvMapper } from '../../../../utils/csvMapperUtils';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import { scopesConn, stixCoreObjectFilesAndHistoryAskJobImportMutation } from '../../common/stix_core_objects/StixCoreObjectFilesAndHistory';
import ExternalReferencesList from './ExternalReferencesList';
import { toShowMorePagination } from '../../../../utils/hooks/useShowMore';
import { StixCoreObjectExternalReferencesLinesQuery } from './__generated__/StixCoreObjectExternalReferencesLinesQuery.graphql';
import { StixCoreObjectExternalReferencesLinesPaginationQuery } from './__generated__/StixCoreObjectExternalReferencesLinesPaginationQuery.graphql';
import { StixCoreObjectExternalReferencesLines_data$key } from './__generated__/StixCoreObjectExternalReferencesLines_data.graphql';

export const stixCoreObjectExternalReferencesLinesQuery = graphql`
  query StixCoreObjectExternalReferencesLinesQuery($count: Int!, $cursor: ID, $id: String!, $search: String) {
    ...StixCoreObjectExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id, search: $search)
  }
`;

const stixCoreObjectExternalReferencesLinesFragment = graphql`
  fragment StixCoreObjectExternalReferencesLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 7 }
    cursor: { type: "ID" }
    search: { type: "String" }
    id: { type: "String!" }
  )
  @refetchable(queryName: "StixCoreObjectExternalReferencesLinesPaginationQuery") {
    stixCoreObject(id: $id) {
      id
      externalReferences(first: $count, after: $cursor, search: $search)
        @connection(key: "Pagination_externalReferences", filters: []) {
        pageInfo {
          endCursor
          hasNextPage
          globalCount
        }
        edges {
          node {
            id
            ...ExternalReferenceLine_externalReference
          }
        }
      }
    }
    connectorsForImport {
      id
      name
      active
      connector_scope
      updated_at
      configurations {
        id
        name
        configuration
      }
    }
  }
`;

const importValidation = (t: (value: string) => string) => Yup.object().shape({
  connector_id: Yup.string().required(t('This field is required')),
});

interface Connector {
  readonly active: boolean | null | undefined;
  readonly connector_scope: ReadonlyArray<string> | null | undefined;
  readonly id: string;
  readonly name: string;
  readonly updated_at: unknown;
  readonly configurations: ReadonlyArray<{
    readonly configuration: string;
    readonly id: string;
    readonly name: string;
  }> | null | undefined;
}

interface StixCoreObjectExternalReferencesLinesProps {
  stixCoreObjectId: string;
  queryRef: PreloadedQuery<StixCoreObjectExternalReferencesLinesQuery>;
  // The term searched in the references, and the search of a new term
  search?: string;
  onSearch?: (term: string) => void;
}

// The "External references" panel of an entity overview: the shared panel, with the import of the attached files
const StixCoreObjectExternalReferencesLines = ({
  stixCoreObjectId,
  queryRef,
  search,
  onSearch,
}: StixCoreObjectExternalReferencesLinesProps) => {
  const { t_i18n } = useFormatter();
  const queryData = usePreloadedQuery(stixCoreObjectExternalReferencesLinesQuery, queryRef);
  const relayPagination = usePaginationFragment<
    StixCoreObjectExternalReferencesLinesPaginationQuery,
    StixCoreObjectExternalReferencesLines_data$key
  >(stixCoreObjectExternalReferencesLinesFragment, queryData);
  const { data } = relayPagination;
  const externalReferences = data.stixCoreObject?.externalReferences;

  // Import of an attached file
  const [fileToImport, setFileToImport] = useState<FileLine_file$data | null>(null);
  const [selectedConnector, setSelectedConnector] = useState<Connector | null>(null);
  const handleSelectConnector = (_: string, value: string) => {
    setSelectedConnector(data.connectorsForImport?.find((c) => c?.id === value) ?? null);
  };
  const invalidCsvMapper = selectedConnector?.name === 'ImportCsv'
    && selectedConnector?.configurations?.length === 0;
  const importConnsPerFormat = data.connectorsForImport
    ? scopesConn(data.connectorsForImport)
    : {};
  const handleOpenImport = (file: FileLine_file$data | undefined) => {
    if (file) {
      setFileToImport(file);
    }
  };
  const handleCloseImport = () => {
    setFileToImport(null);
  };
  const onSubmitImport: FormikConfig<{ connector_id: string; configuration: string }>['onSubmit'] = (
    values,
    { setSubmitting, resetForm },
  ) => {
    commitMutation({
      mutation: stixCoreObjectFilesAndHistoryAskJobImportMutation,
      variables: {
        fileName: fileToImport?.id,
        connectorId: values.connector_id,
        bypassEntityId: stixCoreObjectId,
        configuration: values.configuration,
      },
      onCompleted: () => {
        setSubmitting(false);
        resetForm();
        handleCloseImport();
        MESSAGING$.notifySuccess('Import successfully asked');
      },
      updater: undefined,
      optimisticUpdater: undefined,
      optimisticResponse: undefined,
      onError: undefined,
      setSubmitting: undefined,
    });
  };
  const [hasUserChoiceCsvMapper, setHasUserChoiceCsvMapper] = useState(false);
  const onCsvMapperSelection = (option: CsvMapperFieldOption | string) => {
    const parsedOption = typeof option === 'string' ? JSON.parse(option) : option;
    const parsedRepresentations = JSON.parse(parsedOption.representations);
    const selectedCsvMapper = {
      ...parsedOption,
      representations: [...parsedRepresentations],
    };
    const hasUserChoiceCsvMapperRepresentations = resolveHasUserChoiceParsedCsvMapper(selectedCsvMapper);
    setHasUserChoiceCsvMapper(hasUserChoiceCsvMapperRepresentations);
  };

  return (
    <>
      <ExternalReferencesList
        objectId={stixCoreObjectId}
        edges={externalReferences?.edges ?? []}
        globalCount={externalReferences?.pageInfo.globalCount}
        pagination={toShowMorePagination(relayPagination)}
        search={search}
        onSearch={onSearch}
        fileImport={{ connectorsPerFormat: importConnsPerFormat, onOpenImport: handleOpenImport }}
        cardPadding="horizontal"
      />
      <Formik
        enableReinitialize={true}
        initialValues={{ connector_id: '', configuration: '' }}
        validationSchema={importValidation(t_i18n)}
        onSubmit={onSubmitImport}
        onReset={handleCloseImport}
      >
        {({ submitForm, handleReset, setFieldValue, isSubmitting, isValid }) => (
          <Form style={{ margin: '0 0 20px 0' }}>
            <Dialog
              open={!!fileToImport}
              onClose={() => handleReset()}
              title={t_i18n('Launch an import')}
            >
              <Field
                component={SelectFieldFds}
                name="connector_id"
                label={t_i18n('Connector')}
                fullWidth={true}
                containerstyle={{ width: '100%' }}
                onChange={handleSelectConnector}
              >
                {data.connectorsForImport?.map((connector, i) => {
                  const disabled = !fileToImport
                    || (connector
                      && connector.connector_scope
                      && connector.connector_scope.length > 0
                      && !includes(
                        fileToImport.metaData?.mimetype,
                        connector.connector_scope,
                      ));
                  return (
                    <SelectItem
                      key={i}
                      value={connector?.id ?? ''}
                      disabled={disabled || !connector?.active}
                    >
                      {connector?.name}
                    </SelectItem>
                  );
                })}
              </Field>
              {(selectedConnector?.configurations?.length ?? 0) > 0
                ? (
                    <Field
                      component={SelectFieldFds}
                      variant="outlined"
                      name="configuration"
                      label={t_i18n('Configuration')}
                      fullWidth={true}
                      containerstyle={{ marginTop: 20, width: '100%' }}
                      onChange={(_: string, option: CsvMapperFieldOption) => onCsvMapperSelection(option)}
                    >
                      {(selectedConnector?.configurations ?? []).map((config) => {
                        return (
                          <SelectItem
                            key={config.id}
                            value={config.configuration}
                          >
                            {config.name}
                          </SelectItem>
                        );
                      })}
                    </Field>
                  ) : <ManageImportConnectorMessage name={selectedConnector?.name} />
              }
              {selectedConnector?.name === 'ImportCsv'
                && hasUserChoiceCsvMapper
                && (
                  <ObjectMarkingField
                    name="objectMarking"
                    style={fieldSpacingContainerStyle}
                    setFieldValue={setFieldValue}
                  />
                )
              }
              <DialogActions>
                <Button variant="secondary" onClick={handleReset} disabled={isSubmitting}>
                  {t_i18n('Cancel')}
                </Button>
                <Button
                  onClick={submitForm}
                  disabled={isSubmitting || !isValid || invalidCsvMapper || !selectedConnector}
                >
                  {t_i18n('Create')}
                </Button>
              </DialogActions>
            </Dialog>
          </Form>
        )}
      </Formik>
    </>
  );
};

export default StixCoreObjectExternalReferencesLines;
