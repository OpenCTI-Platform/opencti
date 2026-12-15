import { useState } from 'react';
import Card from '@common/card/Card';
import IconButton from '@common/button/IconButton';
import { CloudUploadOutlined, FileDownloadOutlined } from '@mui/icons-material';
import Stack from '@mui/material/Stack';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { graphql } from 'react-relay';
import { useFormatter } from '../../../../../components/i18n';
import SearchInput from '../../../../../components/SearchInput';
import { usePaginationLocalStorage } from '../../../../../utils/hooks/useLocalStorage';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../../utils/hooks/useHelper';
import { APP_BASE_PATH, fetchQuery, handleError } from '../../../../../relay/environment';
import ConfigPresetPartialImportDialog from '../../config_preset/import/partial/ConfigPresetPartialImportDialog';
import useConfigPresetPartialImportAccess from '../../config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../../config_preset/export/useConfigPresetExportAccess';
import { SubTypeQuery$variables } from '../__generated__/SubTypeQuery.graphql';
import { useSubTypeOutletContext } from '../SubTypeOutletContext';
import EntitySettingAttributes from './EntitySettingAttributes';
import { EntitySettingAttributesCardExportMutation } from './__generated__/EntitySettingAttributesCardExportMutation.graphql';

const ATTRIBUTES_CONFIG_PRESET_TYPE = 'attributes';

const entitySettingAttributesCardExportMutation = graphql`
  mutation EntitySettingAttributesCardExportMutation($selections: [ConfigPresetSelectionInput!]!) {
    configPresetExport(selections: $selections) {
      id
    }
  }
`;

// After an import: the attributes of the tab and the settings the creation forms read are read again
const entitySettingAttributesCardRefetchQuery = graphql`
  query EntitySettingAttributesCardRefetchQuery($targetType: String!) {
    entitySettingByType(targetType: $targetType) {
      ...EntitySettingsFragment_entitySetting
      ...EntitySettingAttributes_entitySetting
    }
  }
`;

const EntitySettingAttributesCard = () => {
  const { t_i18n } = useFormatter();

  const { subType } = useSubTypeOutletContext();

  const LOCAL_STORAGE_KEY = `${subType.id}-attributes`;
  const { viewStorage, helpers } = usePaginationLocalStorage<SubTypeQuery$variables>(
    LOCAL_STORAGE_KEY,
    { searchTerm: '' },
  );
  const { searchTerm } = viewStorage;

  const [commitExport, exporting] = useApiMutation<EntitySettingAttributesCardExportMutation>(entitySettingAttributesCardExportMutation);
  const { isFeatureEnable } = useHelper();
  const isAttributesPresetEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  const canExport = useConfigPresetExportAccess() && isAttributesPresetEnabled;
  const canImport = useConfigPresetPartialImportAccess() && isAttributesPresetEnabled;
  const [importDialogOpen, setImportDialogOpen] = useState(false);

  const exportAttributes = () => {
    commitExport({
      variables: { selections: [{ type: ATTRIBUTES_CONFIG_PRESET_TYPE, items: [subType.id] }] },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
      },
    });
  };

  const onBundleImported = () => {
    fetchQuery(
      entitySettingAttributesCardRefetchQuery,
      { targetType: subType.id },
      { fetchPolicy: 'network-only' },
    ).toPromise().catch((err) => handleError(err));
  };

  return (
    <>
      <Card
        title={t_i18n('Attributes')}
        titleSx={{ alignItems: 'end' }}
        sx={{ paddingTop: 0, paddingBottom: 0 }}
        action={(
          <Stack direction="row" sx={{ alignItems: 'center', gap: 1 }}>
            {canExport && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <span style={{ display: 'inline-flex' }}>
                    <IconButton
                      onClick={exportAttributes}
                      disabled={exporting}
                      size="small"
                      color="primary"
                      aria-label={t_i18n('Export the attribute settings')}
                    >
                      <FileDownloadOutlined fontSize="small" color="primary" />
                    </IconButton>
                  </span>
                </TooltipTrigger>
                <TooltipContent>{t_i18n('Export the attribute settings')}</TooltipContent>
              </Tooltip>
            )}
            {canImport && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <span style={{ display: 'inline-flex' }}>
                    <IconButton
                      onClick={() => setImportDialogOpen(true)}
                      size="small"
                      color="primary"
                      aria-label={t_i18n('Import attribute settings')}
                    >
                      <CloudUploadOutlined fontSize="small" color="primary" />
                    </IconButton>
                  </span>
                </TooltipTrigger>
                <TooltipContent>{t_i18n('Import attribute settings')}</TooltipContent>
              </Tooltip>
            )}
            <SearchInput
              variant="thin"
              onSubmit={helpers.handleSearch}
              keyword={searchTerm}
            />
          </Stack>
        )}
      >
        <EntitySettingAttributes
          entitySettingsData={subType.settings}
          searchTerm={searchTerm}
        />
      </Card>
      {canImport && (
        <ConfigPresetPartialImportDialog
          open={importDialogOpen}
          onClose={() => setImportDialogOpen(false)}
          title={t_i18n('Import attribute settings')}
          type={ATTRIBUTES_CONFIG_PRESET_TYPE}
          scope={subType.id}
          itemsLabel={t_i18n('attribute settings')}
          onBundleImported={onBundleImported}
        />
      )}
    </>
  );
};

export default EntitySettingAttributesCard;
