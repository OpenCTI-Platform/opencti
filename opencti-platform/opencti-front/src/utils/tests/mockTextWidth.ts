import { vi } from 'vitest';

/**
 * jsdom has no layout: give every text and every column a width, in pixels.
 * A text wider than its column is cut. `vi.restoreAllMocks()` removes the widths.
 */
export const mockTextWidth = (text: number, column: number) => {
  vi.spyOn(Range.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, text, 20));
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, column, 20));
  // What a browser answers for the same widths: whole numbers, the first never under the second
  vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(Math.round(column));
  vi.spyOn(Element.prototype, 'scrollWidth', 'get').mockReturnValue(Math.max(Math.round(text), Math.round(column)));
};
