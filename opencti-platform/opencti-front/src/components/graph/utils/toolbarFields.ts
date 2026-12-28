const FOCUSABLE = 'input:not([type="hidden"]), select, textarea, button, a[href], [tabindex]';

const isFocusableField = (field: HTMLElement) => field.matches(FOCUSABLE)
  && !(field as HTMLButtonElement).disabled
  && field.getAttribute('tabindex') !== '-1'
  && !field.closest('[hidden], [aria-hidden="true"]');

/**
 * What Tab reaches in a submenu or a panel: enabled, drawn, and left in the tab order by the control
 * (a clear button with tabindex="-1" stays out of it).
 */
export const focusableFields = (container: HTMLElement) => Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE))
  .filter(isFocusableField);

/**
 * The field a panel or a submenu focuses when it opens. The content marks it with `data-autofocus`, on the field
 * or on a control holding it (a slider): a picked value drawn before the field must not take the focus, as
 * Backspace or Enter would then remove it. Without a mark, the first field.
 */
export const initialField = (container: HTMLElement): HTMLElement | undefined => {
  const marked = container.querySelector<HTMLElement>('[data-autofocus]');
  const markedField = marked && (isFocusableField(marked) ? marked : focusableFields(marked)[0]);
  return markedField || focusableFields(container)[0];
};
