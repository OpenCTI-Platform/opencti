import React, { BaseSyntheticEvent, FunctionComponent, useRef, useState } from 'react';
import VisuallyHiddenInput from '@components/common/VisuallyHiddenInput';
import IngestionFeedImportDialog from '@components/data/IngestionFeedImportDialog';
import useConfigPresetPartialImportAccess from '@components/settings/config_preset/import/partial/useConfigPresetPartialImportAccess';
import { graphql } from 'react-relay';
import { FileUploadOutlined } from '@mui/icons-material';
import ToggleButton from '@mui/material/ToggleButton';
import { useNavigate, useParams } from 'react-router';
import XtmHubDialogConnectivityLost from '@components/xtm_hub/dialog/connectivity-lost';
import { fetchQuery, MESSAGING$ } from '../../../../relay/environment';
import { useFormatter } from '../../../../components/i18n';
import useXtmHubDownloadDocument from '../../../../utils/hooks/useXtmHubDownloadDocument';
import { PaginationOptions } from '../../../../components/list_lines';
import { IngestionTaxiiImportQuery$data } from '@components/data/ingestionTaxii/__generated__/IngestionTaxiiImportQuery.graphql';
import IngestionTaxiiCreation from '@components/data/ingestionTaxii/IngestionTaxiiCreation';

export const taxiiFeedImportQuery = graphql`
  query IngestionTaxiiImportQuery($file: Upload!) {
    taxiiFeedAddInputFromImport(file: $file) {
        name
        description
        uri
        scheduling_period
        version
        collection
        authentication_type
        added_after_start
        ssl_verify
        confidence_to_score
    }
  }
`;

interface IngestionTaxiiImportProps {
  paginationOptions: PaginationOptions;
  // Hide the upload toggle when the import is driven externally (Hub deep link).
  hideTrigger?: boolean;
  // Called when the prefilled creation drawer closes (creation or cancel).
  onClose?: () => void;
  // Called with the id of the created feed.
  onCreated?: (id: string) => void;
  // Called after feeds are imported from a configuration bundle.
  onBundleImported?: () => void;
}
const IngestionTaxiiImport: FunctionComponent<IngestionTaxiiImportProps> = ({ paginationOptions, hideTrigger, onClose, onCreated, onBundleImported }) => {
  const { fileId, serviceInstanceId } = useParams();
  const navigate = useNavigate();
  const inputFileRef = useRef<HTMLInputElement>(null);
  const canImportFromBundle = useConfigPresetPartialImportAccess();
  const [bundleImportOpen, setBundleImportOpen] = useState(false);
  const [open, setOpen] = useState<boolean>(false);
  const [ingestTaxiiData, setIngestTaxiiData] = useState<IngestionTaxiiImportQuery$data['taxiiFeedAddInputFromImport'] | undefined>(undefined);
  const { t_i18n } = useFormatter();

  const handleFileImport = async (file: File) => {
    if (!file) return;
    try {
      const data = await fetchQuery(taxiiFeedImportQuery, { file }).toPromise();
      const { taxiiFeedAddInputFromImport } = data as IngestionTaxiiImportQuery$data;
      setIngestTaxiiData(taxiiFeedAddInputFromImport);
      setOpen(true);
      if (inputFileRef.current) {
        inputFileRef.current.value = '';
      }
    } catch (e) {
      MESSAGING$.notifyRelayError(e);
    }
  };

  const fileImport = (event: BaseSyntheticEvent) => {
    const file = event.target.files[0];
    handleFileImport(file);
  };

  const handleDownloadError = () => {
    navigate('/dashboard/integrations/deployed?kind=taxii');
    MESSAGING$.notifyError(t_i18n('An error occurred while importing Taxii Feed configuration.'));
  };

  const { dialogConnectivityLostStatus } = useXtmHubDownloadDocument({
    serviceInstanceId,
    fileId,
    onSuccess: handleFileImport,
    onError: handleDownloadError,
  });

  const handleConfirm = () => {
    navigate('/redirect/connect-xtm-hub');
  };

  const handleCancel = () => {
    navigate('/dashboard/workspaces/dashboards');
  };

  return (
    <>
      <XtmHubDialogConnectivityLost
        status={dialogConnectivityLostStatus}
        onConfirm={handleConfirm}
        onCancel={handleCancel}
      />
      {!hideTrigger && (
        <ToggleButton
          value="import"
          size="small"
          sx={{ marginLeft: 1 }}
          title={t_i18n('Import a Taxii Feed')}
          onClick={() => (canImportFromBundle ? setBundleImportOpen(true) : inputFileRef?.current?.click())}
        >
          <FileUploadOutlined fontSize="small" color="primary" />
        </ToggleButton>
      )}
      <VisuallyHiddenInput
        ref={inputFileRef}
        type="file"
        accept="application/JSON"
        onChange={fileImport}
      />
      {canImportFromBundle && (
        <IngestionFeedImportDialog
          open={bundleImportOpen}
          onClose={() => setBundleImportOpen(false)}
          title={t_i18n('Import a Taxii Feed')}
          type="taxiiFeeds"
          itemsLabel={t_i18n('TAXII feeds')}
          fileInputRef={inputFileRef}
          onImported={onBundleImported}
        />
      )}
      <IngestionTaxiiCreation
        open={open}
        onCreated={onCreated}
        handleClose={() => {
          setOpen(false);
          onClose?.();
        }}
        ingestionTaxiiData={ingestTaxiiData}
        paginationOptions={paginationOptions}
        triggerButton={false}
        drawerSettings={{
          title: t_i18n('Import a Taxii Feed'),
          button: t_i18n('Create'),
        }}
      />
    </>
  );
};

export default IngestionTaxiiImport;
