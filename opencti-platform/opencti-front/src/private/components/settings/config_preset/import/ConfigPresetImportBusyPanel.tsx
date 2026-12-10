import React, { FunctionComponent, ReactNode } from 'react';
import { useTheme } from '@mui/material/styles';
import { Paper, Text } from '@filigran/design-system';
import type { Theme } from '../../../../../components/Theme';

interface ConfigPresetImportBusyPanelProps {
  title: string;
  children: ReactNode;
}

// What a bundle is doing, in the place under the upload field: its title, then its progress or what the user can do meanwhile
const ConfigPresetImportBusyPanel: FunctionComponent<ConfigPresetImportBusyPanelProps> = ({ title, children }) => {
  const theme = useTheme<Theme>();
  return (
    <Paper elevation={1} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5) }}>
      <Text variant="title-sm">{title}</Text>
      {children}
    </Paper>
  );
};

export default ConfigPresetImportBusyPanel;
