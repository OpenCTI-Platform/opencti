const FOCUSABLE = 'input:not([type="hidden"]), select, textarea, button, a[href], [tabindex]';

/**
 * What Tab reaches in a submenu or a panel: enabled, drawn, and left in the tab order by the control
 * (a clear button with tabindex="-1" stays out of it).
 */
export const focusableFields = (container: HTMLElement) => Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE))
  .filter((field) => !(field as HTMLButtonElement).disabled
    && field.getAttribute('tabindex') !== '-1'
    && !field.closest('[hidden], [aria-hidden="true"]'));
