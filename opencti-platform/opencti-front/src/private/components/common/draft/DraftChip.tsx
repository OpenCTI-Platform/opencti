import React from 'react';
import { useTheme } from '@mui/material/styles';
import { SimplePaletteColorOptions } from '@mui/material';
import { Chip } from '@filigran/design-system';
import type { Theme } from '../../../../components/Theme';
import { useFormatter } from '../../../../components/i18n';
import Tag from '@common/tag/Tag';
import type { DraftStatus } from '@components/drafts/__generated__/Drafts_node.graphql';

export const getDraftModeColor = (theme: Theme) => {
  return (theme.palette.warning as SimplePaletteColorOptions)?.main ?? theme.palette.primary.main;
};

export const DraftChip = () => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const draftColor = getDraftModeColor(theme);

  return (
    <Tag
      label={t_i18n('Draft')}
      color={draftColor}
    />
  );
};

export const DraftStatusChip = ({ draftStatus }: { draftStatus?: DraftStatus | null }) => {
  if (!draftStatus) return <div>-</div>;
  return (
    <Chip
      label={draftStatus}
      severity={draftStatus === 'open' ? 'high' : 'low'}
      style={{ float: 'left' }}
    />
  );
};
