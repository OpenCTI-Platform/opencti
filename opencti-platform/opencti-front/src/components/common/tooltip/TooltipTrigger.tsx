import React from 'react';
import { TooltipTrigger as LibTooltipTrigger } from '@filigran/design-system';

const TooltipTrigger = React.forwardRef<
  React.ElementRef<typeof LibTooltipTrigger>,
  React.ComponentPropsWithoutRef<typeof LibTooltipTrigger>
>(({ onFocus, ...props }, ref) => (
  <LibTooltipTrigger
    ref={ref}
    {...props}
    // FDS-WORKAROUND #106: dropped once TooltipTrigger opens on focus only when :focus-visible (fds-migration/LIBRARY-FEEDBACK.md #106).
    onFocus={(event) => {
      onFocus?.(event);
      if (event.target instanceof Element && event.target.matches(':focus:not(:focus-visible)')) event.preventDefault();
    }}
  />
));
TooltipTrigger.displayName = 'TooltipTrigger';

export default TooltipTrigger;
