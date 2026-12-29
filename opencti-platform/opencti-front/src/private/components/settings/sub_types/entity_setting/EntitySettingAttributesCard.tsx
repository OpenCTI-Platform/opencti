import { BaseSyntheticEvent, useRef, useState } from 'react';
import fileDownload from 'js-file-download';
import VisuallyHiddenInput from '@components/common/VisuallyHiddenInput';
import Card from '@common/card/Card';
import IconButton from '@common/button/IconButton';
import { CloudUploadOutlined, FileDownloadOutlined } from '@mui/icons-material';
import Stack from '@mui/material/Stack';
import { Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../../components/common/tooltip/TooltipTrigger';
import { graphql } from 'react-relay';
import { useFormatter } from '../../../../../components/i18n';
import SearchInput from '../../../../../components/SearchInput';
import { usePaginationLocalStorage } from '../../../../../utils/hooks/useLocalStorage';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../../utils/hooks/useHelper';
import { fetchQuery, handleError, MESSAGING$ } from '../../../../../relay/environment';
import ConfigPresetPartialImportDialog from '../../config_preset/import/partial/ConfigPresetPartialImportDialog';
import useConfigPresetPartialImportAccess from '../../config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../../config_preset/export/useConfigPresetExportAccess';
import { SubTypeQuery$variables } from '../__generated__/SubTypeQuery.graphql';
import { useSubTypeOutletContext } from '../SubTypeOutletContext';
import EntitySettingAttributes from './EntitySettingAttributes';
import { EntitySettingAttributesCardExportQuery$data } from './__generated__/EntitySettingAttributesCardExportQuery.graphql';
import { EntitySettingAttributesCardImportMutation } from './__generated__/EntitySettingAttributesCardImportMutation.graphql';

const ATTRIBUTES_CONFIG_PRESET_TYPE = 'attributes';

const entitySettingAttributesCardExportQuery = graphql`
  query EntitySettingAttributesCardExportQuery($targetType: String!) {
    entitySettingByType(targetType: $targetType) {
      attributesConfigurationExport
    }
  }
`;

const entitySettingAttributesCardImportMutation = graphql`
  mutation EntitySettingAttributesCardImportMutation($targetType: String!, $file: Upload!) {
    entitySettingAttributesConfigurationImport(targetType: $targetType, file: $file) {
      status
      reason
      entitySetting {
        ...EntitySettingsFragment_entitySetting
        ...EntitySettingAttributes_entitySetting
      }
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

  const [exporting, setExporting] = useState(false);
  const [commitImport, importing] = useApiMutation<EntitySettingAttributesCardImportMutation>(entitySettingAttributesCardImportMutation);
  const inputFileRef = useRef<HTMLInputElement>(null);
  const { isFeatureEnable } = useHelper();
  const isAttributesPresetEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  const canExport = useConfigPresetExportAccess() && isAttributesPresetEnabled;
  const canImport = useConfigPresetPartialImportAccess() && isAttributesPresetEnabled;
  const [importDialogOpen, setImportDialogOpen] = useState(false);

  const exportAttributes = async () => {
    setExporting(true);
    try {
      const data = await fetchQuery(
        entitySettingAttributesCardExportQuery,
        { targetType: subType.id },
        { fetchPolicy: 'network-only' },
      ).toPromise() as EntitySettingAttributesCardExportQuery$data;
      const content = data.entitySettingByType?.attributesConfigurationExport;
      if (content) {
        fileDownload(new Blob([content], { type: 'application/json' }), `${subType.id}-attributes.json`);
      }
    } catch (err) {
      handleError(err);
    } finally {
      setExporting(false);
    }
  };

  const onUpload = (event: BaseSyntheticEvent) => {
    const file = event.target.files[0];
    if (!file) return;
    const resetInput = () => {
      if (inputFileRef.current) inputFileRef.current.value = '';
    };
    commitImport({
      variables: { targetType: subType.id, file },
      onError: (error) => {
        resetInput();
        handleError(error);
      },
      onCompleted: (response) => {
        resetInput();
        const { status, reason } = response.entitySettingAttributesConfigurationImport;
        const message = status === 'overwritten' ? t_i18n('Attribute settings imported') : t_i18n('Attribute settings already up to date');
        MESSAGING$.notifySuccess(reason ? `${message}. ${reason}` : message);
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
      {canImport && (
        <VisuallyHiddenInput
          ref={inputFileRef}
          type="file"
          accept="application/JSON"
          onChange={onUpload}
        />
      )}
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
                      disabled={importing}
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
          fileLabel={t_i18n('Import an attribute settings file')}
          fileDescription={t_i18n('The attribute settings of this entity type exported as a JSON file')}
          bundleDescription={t_i18n('Select the attribute settings of this entity type from a full configuration bundle (zip)')}
          onBundleImported={onBundleImported}
          onChooseFile={() => {
            setImportDialogOpen(false);
            inputFileRef.current?.click();
          }}
        />
      )}
    </>
  );
};

export default EntitySettingAttributesCard;
