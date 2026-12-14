import React, { FunctionComponent, ReactNode, useCallback, useEffect, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { FileDownloadOutlined, FileUploadOutlined, PlayArrowOutlined, VisibilityOutlined } from '@mui/icons-material';
import Divider from '@mui/material/Divider';
import { useTheme } from '@mui/material/styles';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import ConfigPresetExportDrawer from './ConfigPresetExportDrawer';
import ConfigPresetWizard from '../ConfigPresetWizard';
import { ConfigPresetExportFooterSessionQuery } from './__generated__/ConfigPresetExportFooterSessionQuery.graphql';

const configPresetExportFooterSessionQuery = graphql`
  query ConfigPresetExportFooterSessionQuery {
    configPresetImportSession {
      status
    }
  }
`;

interface ConfigPresetExportFooterProps {
  // The card's own footer actions, kept above the export button
  children?: ReactNode;
}

// Footer of the Enterprise Edition card when the configuration preset export is available
const ConfigPresetExportFooter: FunctionComponent<ConfigPresetExportFooterProps> = ({ children }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const environment = useRelayEnvironment();
  const [open, setOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);
  // The status of an import started earlier and not closed yet: the wizard opens on it, not on the upload
  const [pendingStatus, setPendingStatus] = useState<string | null>(null);
  const refreshPendingImport = useCallback(() => {
    fetchQuery<ConfigPresetExportFooterSessionQuery>(environment, configPresetExportFooterSessionQuery, {}, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => setPendingStatus(data?.configPresetImportSession?.status ?? null))
      .catch(() => undefined);
  }, [environment]);
  useEffect(() => {
    if (!wizardOpen) {
      refreshPendingImport();
    }
  }, [wizardOpen, refreshPendingImport]);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5), width: '100%' }}>
      {children && (
        <>
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: theme.spacing(1) }}>
            {children}
          </div>
          <Divider />
        </>
      )}
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: theme.spacing(1) }}>
        {pendingStatus === 'FINISHED' && (
          <Button startIcon={<VisibilityOutlined />} onClick={() => setWizardOpen(true)}>
            {t_i18n('View Bootstrap Platform Bundle import result')}
          </Button>
        )}
        {pendingStatus && pendingStatus !== 'FINISHED' && (
          <Button startIcon={<PlayArrowOutlined />} onClick={() => setWizardOpen(true)}>
            {t_i18n('Resume Bootstrap Platform Bundle import')}
          </Button>
        )}
        {!pendingStatus && (
          <Button variant="secondary" startIcon={<FileUploadOutlined />} onClick={() => setWizardOpen(true)}>
            {t_i18n('Import Bootstrap Platform Bundle')}
          </Button>
        )}
        <Button variant="secondary" startIcon={<FileDownloadOutlined />} onClick={() => setOpen(true)}>
          {t_i18n('Export Bootstrap Platform Bundle')}
        </Button>
      </div>
      <ConfigPresetExportDrawer open={open} onClose={() => setOpen(false)} />
      {wizardOpen && <ConfigPresetWizard onClose={() => setWizardOpen(false)} />}
    </div>
  );
};

export default ConfigPresetExportFooter;
