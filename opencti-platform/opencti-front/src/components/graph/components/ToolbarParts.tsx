import React, { CSSProperties, ReactNode, useId } from 'react';
import Divider from '@mui/material/Divider';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { TOOLBAR_GAP_PX } from '../utils/graphToolbarOverflow';

/**
 * Data attributes the toolbar measures (see `useToolbarRoom`).
 * The parts below write them; the selectors read them. Keep both here.
 */
export const PINNED_SELECTOR = ':scope > [data-toolbar-pinned]:not([data-toolbar-creation])';
export const CREATION_SELECTOR = ':scope > [data-toolbar-creation]';
export const WIDE_CONTROL_SELECTOR = '[data-toolbar-action]';
export const WIDE_CONTROL_ID_ATTRIBUTE = 'data-toolbar-action';

/**
 * A part of the toolbar row that never moves to "More actions".
 * The toolbar measures pinned parts to know how much room is left for the actions.
 * `creation` marks the parts that can fold into one button (the graph creation tools).
 * They are measured separately, because they fold.
 */
export const Pinned = ({ children, style, label, creation }: { children: ReactNode; style?: CSSProperties; label?: string; creation?: boolean }) => (
  <div
    data-toolbar-pinned=""
    data-toolbar-creation={creation ? '' : undefined}
    role={label ? 'group' : undefined}
    aria-label={label}
    style={{ display: 'flex', alignItems: 'center', gap: TOOLBAR_GAP_PX, flexShrink: 0, ...style }}
  >
    {children}
  </div>
);

const FOCUSABLE = 'input:not([type="hidden"]), select, textarea, button, a[href], [tabindex]';

/**
 * What Tab reaches in a submenu or a panel: enabled, drawn, and left in the tab order by the control
 * (a clear button with tabindex="-1" stays out of it).
 */
export const focusableFields = (container: HTMLElement) => Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE))
  .filter((field) => !(field as HTMLButtonElement).disabled
    && field.getAttribute('tabindex') !== '-1'
    && !field.closest('[hidden], [aria-hidden="true"]'));

/**
 * Calls a render function as its own component.
 * This keeps the hooks of the render function working when its control moves between the row and "More actions".
 */
export const RenderFunction = ({ render }: { render: () => ReactNode }) => <>{render()}</>;

/**
 * A wide control (a select, a combobox) in the row. Measured by its id, and watched for size changes through `observe`.
 * With a `disabledReason`, it says why it is not available, as a disabled icon button does and as its entry in
 * "More actions" does: the field is only drawn, and its wrapper is the control, named by `label`.
 */
export const WideControl = ({ id, label, disabledReason, render, observe }: {
  id: string;
  label: string;
  disabledReason?: string;
  render: () => ReactNode;
  observe: (element: HTMLDivElement | null) => (() => void) | undefined;
}) => {
  const reasonId = useId();
  return (
    <div ref={observe} data-toolbar-action={id} style={{ display: 'flex', alignItems: 'center', flexShrink: 0 }}>
      {disabledReason ? (
        <Tooltip>
          <TooltipTrigger asChild>
            {/* FDS-WORKAROUND #68: a disabled field cannot trigger its own tooltip - see fds-migration/LIBRARY-FEEDBACK.md #68 */}
            <span
              role="button"
              tabIndex={0}
              aria-label={label}
              aria-disabled
              aria-describedby={reasonId}
              className="inline-flex rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-focus focus-visible:ring-filigran-brand-primary"
            >
              {/* Out of the keyboard path and of the accessibility tree: the pointer reaches the wrapper through it.
                  aria-hidden also keeps the roving focus of the toolbar off the field. */}
              <span inert aria-hidden style={{ display: 'contents' }}>
                <RenderFunction render={render} />
              </span>
              <span id={reasonId} hidden>{disabledReason}</span>
            </span>
          </TooltipTrigger>
          <TooltipContent side="top">
            {label}
            <br />
            {disabledReason}
          </TooltipContent>
        </Tooltip>
      ) : (
        <RenderFunction render={render} />
      )}
    </div>
  );
};

export const GroupDivider = () => <Divider orientation="vertical" aria-hidden sx={{ height: 24, marginX: 1, flexShrink: 0 }} />;
