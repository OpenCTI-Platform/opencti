import React, { FunctionComponent } from 'react';
import { Alert, Text } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';

interface ConfigPresetImportMessagesProps {
  itemsCount: number;
  incompatibleCount: number;
  isOtherImportRunning: boolean;
  startedBy?: string | null;
  // Why the last import went back to the selection before its first item: Apply tries again
  abortError?: { readonly message: string } | null;
}

// What the admin reads above the actions of the preview: the compatibility of the bundle and who blocks Apply
const ConfigPresetImportMessages: FunctionComponent<ConfigPresetImportMessagesProps> = ({
  itemsCount,
  incompatibleCount,
  isOtherImportRunning,
  startedBy,
  abortError,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2) }}>
      {abortError && (
        <Alert severity="error" elevation={1} title={t_i18n('The import stopped before its first item')} description={`${abortError.message} ${t_i18n('Nothing was written. Apply to try again.')}`} />
      )}
      {incompatibleCount > 0 ? (
        <Alert
          severity="warning"
          elevation={1}
          title={t_i18n('{count} items. {incompatible} exported from an incompatible OpenCTI version will not be imported.', { values: { count: itemsCount, incompatible: incompatibleCount } })}
        />
      ) : (
        <Alert
          severity="success"
          elevation={1}
          title={t_i18n('{count} items. Compatible with your OpenCTI version.', { values: { count: itemsCount } })}
        />
      )}
      {isOtherImportRunning && <Text variant="content-compact">{t_i18n('Apply is available once the import in progress is over.')}</Text>}
      {startedBy && <Text variant="content-compact">{t_i18n('Started by {name}', { values: { name: startedBy } })}</Text>}
    </div>
  );
};

export default ConfigPresetImportMessages;
