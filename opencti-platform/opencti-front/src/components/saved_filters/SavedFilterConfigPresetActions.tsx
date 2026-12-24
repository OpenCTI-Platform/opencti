import React, { lazy, Suspense, SyntheticEvent, useState } from 'react';
import { graphql } from 'react-relay';
import IconButton from '@common/button/IconButton';
import { FileDownloadOutlined, FileUploadOutlined } from '@mui/icons-material';
import { useFormatter } from '../i18n';
import useApiMutation from '../../utils/hooks/useApiMutation';
import useHelper from '../../utils/hooks/useHelper';
import { APP_BASE_PATH } from '../../relay/environment';
import useConfigPresetPartialImportAccess from '../../private/components/settings/config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../../private/components/settings/config_preset/export/useConfigPresetExportAccess';
import { SavedFilterConfigPresetActionsExportMutation } from './__generated__/SavedFilterConfigPresetActionsExportMutation.graphql';

const ConfigPresetPartialImportDialog = lazy(() => import('../../private/components/settings/config_preset/import/partial/ConfigPresetPartialImportDialog'));

export const SAVED_FILTERS_CONFIG_PRESET_TYPE = 'savedFilters';

const savedFilterConfigPresetActionsExportMutation = graphql`
  mutation SavedFilterConfigPresetActionsExportMutation($selections: [ConfigPresetSelectionInput!]!) {
    configPresetExport(selections: $selections) {
      id
    }
  }
`;

type SavedFilterMember = { readonly entity_type: string };

// Only a shared saved filter is a configuration item: the global export does not list a private one either
export const isSavedFilterSharedOutsideUsers = (authorizedMembers: ReadonlyArray<SavedFilterMember>) => {
  return authorizedMembers.some((member) => member.entity_type !== 'User');
};

export const useSavedFilterConfigPresetAccess = () => {
  const { isFeatureEnable } = useHelper();
  const isEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  return {
    canExport: useConfigPresetExportAccess() && isEnabled,
    canImport: useConfigPresetPartialImportAccess() && isEnabled,
  };
};

export const SavedFilterExportButton = ({ standardId, isExportable }: { standardId: string; isExportable: boolean }) => {
  const { t_i18n } = useFormatter();
  const [commitExport, exporting] = useApiMutation<SavedFilterConfigPresetActionsExportMutation>(savedFilterConfigPresetActionsExportMutation);

  const exportSavedFilter = (event: SyntheticEvent) => {
    event.stopPropagation();
    event.preventDefault();
    commitExport({
      variables: { selections: [{ type: SAVED_FILTERS_CONFIG_PRESET_TYPE, items: [standardId] }] },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
      },
    });
  };

  return (
    // A click on the disabled button must not select the saved filter of the row
    <span role="presentation" style={{ display: 'inline-flex' }} onClick={(event) => event.stopPropagation()}>
      <IconButton
        color="primary"
        onClick={exportSavedFilter}
        disabled={exporting || !isExportable}
        size="small"
        sx={{ padding: '4px' }}
        tooltip={isExportable
          ? t_i18n('Export this saved filter')
          : t_i18n('Only the saved filters shared with a group, an organization or the whole platform can be exported')}
        aria-label={t_i18n('Export this saved filter')}
      >
        <FileDownloadOutlined sx={{ fontSize: 18 }} />
      </IconButton>
    </span>
  );
};

// The import of a bundle keeps the saved filters of this list only (its scope)
export const SavedFilterImportButton = ({ scope, onImported }: { scope: string; onImported: () => void }) => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);

  return (
    <>
      <IconButton
        color="primary"
        onClick={() => setOpen(true)}
        size="small"
        tooltip={t_i18n('Import saved filters')}
        aria-label={t_i18n('Import saved filters')}
      >
        <FileUploadOutlined fontSize="small" />
      </IconButton>
      <Suspense fallback={null}>
        <ConfigPresetPartialImportDialog
          open={open}
          onClose={() => setOpen(false)}
          title={t_i18n('Import saved filters')}
          type={SAVED_FILTERS_CONFIG_PRESET_TYPE}
          scope={scope}
          itemsLabel={t_i18n('saved filters')}
          onBundleImported={onImported}
        />
      </Suspense>
    </>
  );
};
