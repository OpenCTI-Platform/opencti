import React, { useState } from 'react';
import { Box, Collapse } from '@mui/material';
import { Icon, Text } from '@filigran/design-system';

interface HuntDisclosureProps {
  title: string;
  children: React.ReactNode;
}

// What matters less stays folded, one click away.
const HuntDisclosure = ({ title, children }: HuntDisclosureProps) => {
  const [open, setOpen] = useState(false);
  return (
    <Box>
      <Box
        component="button"
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="text-default-secondary"
        sx={{ display: 'flex', alignItems: 'center', gap: 1, width: '100%', px: 1, py: 1, border: 0, borderRadius: '4px', background: 'none', cursor: 'pointer', '&:hover': { background: 'var(--bg-elevation-default-layer-2)' } }}
      >
        <Icon name={open ? 'chevron-down' : 'chevron-right'} size={16} />
        <Text variant="content-compact" as="span">{title}</Text>
      </Box>
      <Collapse in={open} unmountOnExit>{children}</Collapse>
    </Box>
  );
};

export default HuntDisclosure;
