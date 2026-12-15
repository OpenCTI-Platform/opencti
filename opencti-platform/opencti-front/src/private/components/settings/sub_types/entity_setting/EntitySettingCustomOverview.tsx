import { useState } from 'react';
import IconButton from '@common/button/IconButton';
import { CloudUploadOutlined, FileDownloadOutlined, RestartAlt } from '@mui/icons-material';
import Grid from '@mui/material/Grid';
import Paper from '@mui/material/Paper';
import Stack from '@mui/material/Stack';
import Tooltip from '@mui/material/Tooltip';
import { useTheme } from '@mui/material/styles';
import { graphql, useFragment } from 'react-relay';
import ErrorNotFound from '../../../../../components/ErrorNotFound';
import type { Theme } from '../../../../../components/Theme';
import Card from '../../../../../components/common/card/Card';
import { useFormatter } from '../../../../../components/i18n';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../../utils/hooks/useHelper';
import { APP_BASE_PATH, fetchQuery, handleError } from '../../../../../relay/environment';
import ConfigPresetPartialImportDialog from '../../config_preset/import/partial/ConfigPresetPartialImportDialog';
import useConfigPresetPartialImportAccess from '../../config_preset/import/partial/useConfigPresetPartialImportAccess';
import useConfigPresetExportAccess from '../../config_preset/export/useConfigPresetExportAccess';
import { EntitySettingCustomOverviewExportMutation } from './__generated__/EntitySettingCustomOverviewExportMutation.graphql';
import { useSubTypeOutletContext } from '../SubTypeOutletContext';
import EntitySettingsOverviewLayoutCustomization, {
  EntitySettingsOverviewLayoutCustomizationData,
  entitySettingsOverviewLayoutCustomizationEdit,
  entitySettingsOverviewLayoutCustomizationFragment,
} from './EntitySettingsOverviewLayoutCustomization';
import { EntitySettingsOverviewLayoutCustomization_entitySetting$key } from './__generated__/EntitySettingsOverviewLayoutCustomization_entitySetting.graphql';

const OVERVIEW_LAYOUTS_CONFIG_PRESET_TYPE = 'overviewLayouts';

const entitySettingCustomOverviewExportMutation = graphql`
  mutation EntitySettingCustomOverviewExportMutation($selections: [ConfigPresetSelectionInput!]!) {
    configPresetExport(selections: $selections) {
      id
    }
  }
`;

// After an import: the layout of the tab and the one of the overviews (the entity settings of the user) are read again
const entitySettingCustomOverviewRefetchQuery = graphql`
  query EntitySettingCustomOverviewRefetchQuery($targetType: String!) {
    entitySettingByType(targetType: $targetType) {
      ...EntitySettingsFragment_entitySetting
      ...EntitySettingsOverviewLayoutCustomization_entitySetting
    }
  }
`;

const EntitySettingCustomOverview = () => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();

  const { subType } = useSubTypeOutletContext();

  const entitySetting = useFragment(
    entitySettingsOverviewLayoutCustomizationFragment,
    (subType?.settings ?? null) as EntitySettingsOverviewLayoutCustomization_entitySetting$key | null,
  );

  const [commitReset] = useApiMutation((entitySettingsOverviewLayoutCustomizationEdit));
  const [commitExport, exporting] = useApiMutation<EntitySettingCustomOverviewExportMutation>(entitySettingCustomOverviewExportMutation);
  const { isFeatureEnable } = useHelper();
  const isOverviewLayoutPresetEnabled = isFeatureEnable('CONFIG_PRESET_V2');
  const canExport = useConfigPresetExportAccess() && isOverviewLayoutPresetEnabled;
  const canImport = useConfigPresetPartialImportAccess() && isOverviewLayoutPresetEnabled;
  const [importDialogOpen, setImportDialogOpen] = useState(false);

  if (!subType) return <ErrorNotFound />;
  if (!subType.settings) return <ErrorNotFound />;

  if (!entitySetting) {
    return <ErrorNotFound />;
  }

  const resetLayout = () => {
    commitReset({
      variables: {
        ids: [entitySetting.id],
        input: {
          key: 'overview_layout_customization',
          value: [undefined],
        },
      },
    });
  };

  const exportLayout = () => {
    commitExport({
      variables: { selections: [{ type: OVERVIEW_LAYOUTS_CONFIG_PRESET_TYPE, items: [subType.id] }] },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
      },
    });
  };

  // After the import of a layout from a configuration bundle: the entity setting is read again, the tab and the overviews with it.
  // A read that fails is said, as the other reads of this page are: the import itself is done
  const onBundleImported = () => {
    fetchQuery(
      entitySettingCustomOverviewRefetchQuery,
      { targetType: subType.id },
      { fetchPolicy: 'network-only' },
    ).toPromise().catch((err) => handleError(err));
  };

  const layout = entitySetting.overview_layout_customization;

  if (!layout) return null;

  return (
    <Grid container spacing={2}>
      <Grid size={6}>
        <Card
          title={t_i18n('Overview layout customization')}
          action={(
            <Stack direction="row" sx={{ alignItems: 'center', gap: 1 }}>
              {canExport && (
                <Tooltip title={t_i18n('Export the overview layout')}>
                  <IconButton
                    onClick={exportLayout}
                    disabled={exporting}
                    size="small"
                    color="primary"
                    aria-label={t_i18n('Export the overview layout')}
                  >
                    <FileDownloadOutlined fontSize="small" color="primary" />
                  </IconButton>
                </Tooltip>
              )}
              {canImport && (
                <Tooltip title={t_i18n('Import an overview layout')}>
                  <IconButton
                    onClick={() => setImportDialogOpen(true)}
                    size="small"
                    color="primary"
                    aria-label={t_i18n('Import an overview layout')}
                  >
                    <CloudUploadOutlined fontSize="small" color="primary" />
                  </IconButton>
                </Tooltip>
              )}
              <Tooltip title={t_i18n('Reset to default layout')}>
                <IconButton
                  onClick={() => resetLayout()}
                  aria-haspopup="true"
                  size="small"
                  color="primary"
                  aria-label={t_i18n('Reset to default layout')}
                >
                  <RestartAlt fontSize="small" color="primary" />
                </IconButton>
              </Tooltip>
            </Stack>
          )}
        >
          <EntitySettingsOverviewLayoutCustomization
            entitySettingsData={entitySetting as EntitySettingsOverviewLayoutCustomizationData}
          />
        </Card>
      </Grid>
      <Grid size={6}>
        <Card title={t_i18n('Preview')}>
          <Grid container>
            {layout.map(({ key, width, label }) => (
              <Grid size={width} key={key}>
                <Paper
                  className="paper-for-grid"
                  style={{
                    borderRadius: 4,
                    position: 'relative',
                    height: 70,
                    padding: 0,
                    margin: 3,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    boxShadow: 'none',
                    border: `0.5px solid ${theme.palette.border.primary}`,
                  }}
                >
                  {t_i18n(label)}
                </Paper>
              </Grid>
            ))}
          </Grid>
        </Card>
      </Grid>
      {canImport && (
        <ConfigPresetPartialImportDialog
          open={importDialogOpen}
          onClose={() => setImportDialogOpen(false)}
          title={t_i18n('Import an overview layout')}
          type={OVERVIEW_LAYOUTS_CONFIG_PRESET_TYPE}
          scope={subType.id}
          itemsLabel={t_i18n('overview layouts')}
          onBundleImported={onBundleImported}
        />
      )}
    </Grid>
  );
};

export default EntitySettingCustomOverview;
