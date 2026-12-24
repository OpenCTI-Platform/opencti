import React from 'react';
import { Box } from '@mui/material';
import { Icon, IconButton, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import { copyToClipboard } from '../../../utils/utils';

// A query exactly as it was sent, so an analyst can run it again by hand.
const HuntQueryBlock = ({ query }: { query: string }) => {
  const { t_i18n } = useFormatter();
  return (
    <Box
      sx={{
        position: 'relative',
        padding: '10px 44px 10px 12px',
        borderRadius: '4px',
        background: 'var(--bg-elevation-default-layer-2)',
        fontFamily: 'monospace',
        fontSize: 12,
        lineHeight: 1.6,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-all',
      }}
    >
      {query}
      <Box sx={{ position: 'absolute', top: 4, right: 4 }}>
        <Tooltip>
          <TooltipTrigger asChild>
            <IconButton
              size="sm"
              priority="tertiary"
              aria-label={t_i18n('Copy query')}
              icon={<Icon name="copy" size={16} />}
              onClick={() => copyToClipboard(t_i18n, query)}
            />
          </TooltipTrigger>
          <TooltipContent>{t_i18n('Copy query')}</TooltipContent>
        </Tooltip>
      </Box>
    </Box>
  );
};

export default HuntQueryBlock;
