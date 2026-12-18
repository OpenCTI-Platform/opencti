import React from 'react';
import { Link } from 'react-router';
import type { SxProps, Theme } from '@mui/material/styles';
import { Icon } from '@filigran/design-system';
import Button, { ButtonVariant } from './Button';
import { useFormatter } from '../../i18n';

interface ViewAllButtonProps {
  // Page listing every item
  to: string;
  // How many items there are in total
  totalCount: number;
  variant?: ButtonVariant;
  sx?: SxProps<Theme>;
}

// Link to the page listing every item of a shortened list: "View all (count)", same design as the "Show more" button
const ViewAllButton = ({ to, totalCount, variant = 'tertiary', sx }: ViewAllButtonProps) => {
  const { t_i18n } = useFormatter();
  if (totalCount <= 0) return null;
  return (
    <Button
      variant={variant}
      size="small"
      component={Link}
      to={to}
      startIcon={<Icon name="chevron-right" size={16} />}
      sx={sx}
    >
      {`${t_i18n('View all')} (${totalCount})`}
    </Button>
  );
};

export default ViewAllButton;
