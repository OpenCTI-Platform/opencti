import React, { lazy, Suspense, useState } from 'react';
import { graphql } from 'react-relay';
import IconButton from '@common/button/IconButton';
import { FileUploadOutlined } from '@mui/icons-material';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../utils/hooks/useHelper';
import { APP_BASE_PATH } from '../../../../relay/environment';
import useConfigPresetPartialImportAccess from '../config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../config_preset/export/useConfigPresetExportAccess';
import { NotifierConfigPresetActionsExportMutation } from './__generated__/NotifierConfigPresetActionsExportMutation.graphql';

const ConfigPresetPartialImportDialog = lazy(() => import('../config_preset/import/partial/ConfigPresetPartialImportDialog'));

export const NOTIFIERS_CONFIG_PRESET_TYPE = 'notifiers';

const notifierConfigPresetActionsExportMutation = graphql`
  mutation NotifierConfigPresetActionsExportMutation($selections: [ConfigPresetSelectionInput!]!) {
    configPresetExport(selections: $selections) {
      id
    }
  }
`;

export const useNotifierConfigPresetAccess = () => {
  const { isFeatureEnable } = useHelper();
  const isEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  return {
    canExport: useConfigPresetExportAccess() && isEnabled,
    canImport: useConfigPresetPartialImportAccess() && isEnabled,
  };
};

export const useNotifierExport = () => {
  const [commitExport, exporting] = useApiMutation<NotifierConfigPresetActionsExportMutation>(notifierConfigPresetActionsExportMutation);
  const exportNotifier = (standardId: string) => {
    commitExport({
      variables: { selections: [{ type: NOTIFIERS_CONFIG_PRESET_TYPE, items: [standardId] }] },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
      },
    });
  };
  return { exportNotifier, exporting };
};

export const NotifierImportButton = ({ onImported }: { onImported: () => void }) => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);

  return (
    <>
      <IconButton
        color="primary"
        onClick={() => setOpen(true)}
        size="small"
        tooltip={t_i18n('Import notifiers')}
        aria-label={t_i18n('Import notifiers')}
      >
        <FileUploadOutlined fontSize="small" />
      </IconButton>
      <Suspense fallback={null}>
        <ConfigPresetPartialImportDialog
          open={open}
          onClose={() => setOpen(false)}
          title={t_i18n('Import notifiers')}
          type={NOTIFIERS_CONFIG_PRESET_TYPE}
          itemsLabel={t_i18n('notifiers')}
          onBundleImported={onImported}
        />
      </Suspense>
    </>
  );
};
