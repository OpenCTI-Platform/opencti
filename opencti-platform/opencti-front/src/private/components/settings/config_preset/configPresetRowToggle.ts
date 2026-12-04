import type { MouseEvent } from 'react';

// What a click on a row does by itself: check a checkbox (its box or its label), choose in a select, press a button
const ROW_CONTROLS = 'button, a, input, label, select, textarea, [role="checkbox"], [role="combobox"], [role="option"]';

// A click on the row of a group or a type opens or closes it, unless it is on one of the controls of the row. A click in the options of
// a select bubbles to the row through the portal of the options: it is not in the row, and does not count either.
// The chevron stays the control of the keyboard and of assistive technologies; the row is a larger target for the pointer.
export const isConfigPresetRowToggleClick = (event: MouseEvent<HTMLElement>) => {
  const target = event.target as Element;
  if (!event.currentTarget.contains(target)) {
    return false;
  }
  const control = target.closest(ROW_CONTROLS);
  return !control || !event.currentTarget.contains(control);
};
