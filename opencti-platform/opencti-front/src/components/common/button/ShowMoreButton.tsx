import React from 'react';
import type { SxProps, Theme } from '@mui/material/styles';
import { Icon } from '@filigran/design-system';
import Button, { ButtonVariant } from './Button';
import { useFormatter } from '../../i18n';

interface ShowMoreButtonProps {
  // Whether the hidden items are currently shown
  expanded: boolean;
  onToggle: () => void;
  // How many items are folded away: nothing is rendered when there are none
  hiddenCount: number;
  variant?: ButtonVariant;
  sx?: SxProps<Theme>;
}

// Toggle between a shortened list and the whole of it: "Show more (count)" with a down chevron, then "Show less" with an up chevron
const ShowMoreButton = ({ expanded, onToggle, hiddenCount, variant = 'tertiary', sx }: ShowMoreButtonProps) => {
  const { t_i18n } = useFormatter();
  if (hiddenCount <= 0) return null;
  return (
    <Button
      variant={variant}
      size="small"
      onClick={onToggle}
      startIcon={<Icon name={expanded ? 'chevron-up' : 'chevron-down'} size={16} />}
      aria-expanded={expanded}
      sx={sx}
    >
      {expanded ? t_i18n('Show less') : `${t_i18n('Show more')} (${hiddenCount})`}
    </Button>
  );
};

export default ShowMoreButton;
