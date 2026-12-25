import React from 'react';
import Box from '@mui/material/Box';
import { useTheme } from '@mui/material/styles';
import { Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import radioTower from '../../../../static/images/integrations/radio-tower.svg';
import { useFormatter } from '../../../../components/i18n';

interface ErrorObservabilityIndicatorProps {
  // From the connector manifest: undefined or null when the connector does not declare it
  errorObservability?: boolean | null;
  size?: number;
}

// Shown only for the connectors whose manifest says they report their errors to the platform:
// nothing when it says they do not, or does not say.
const ErrorObservabilityIndicator = ({ errorObservability, size = 20 }: ErrorObservabilityIndicatorProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  if (errorObservability !== true) {
    return null;
  }
  const label = t_i18n('This connector reports its errors to OpenCTI');
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* Focusable so keyboard users can open the tooltip, as ConnectorUpdateChip */}
        {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
        <Box
          component="span"
          role="img"
          aria-label={label}
          tabIndex={0}
          data-testid="error-observability-indicator"
          sx={{
            display: 'inline-block',
            flexShrink: 0,
            width: size,
            height: size,
            // A single-colour .svg painted through a mask, so it takes the theme colour
            bgcolor: theme.palette.primary.main,
            mask: `url("${radioTower}") center / contain no-repeat`,
            WebkitMask: `url("${radioTower}") center / contain no-repeat`,
          }}
        />
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
};

export default ErrorObservabilityIndicator;
