import { useEffect, useState } from 'react';

// Bottom margin kept under the canvas so its controls stay inside the visible window
export const CANVAS_BOTTOM_GAP = 16;
export const CANVAS_MIN_HEIGHT = 320;

/**
 * Height that brings the canvas down to the bottom of the window from where it really starts.
 * A fixed offset misses banners and wrapping headers, which pushed the canvas bottom (and the
 * controls pinned to it) below the fold. Null until measured: the caller falls back to its offset.
 */
const useCanvasHeight = (element: HTMLDivElement | null) => {
  const [height, setHeight] = useState<number | null>(null);
  useEffect(() => {
    if (!element) return undefined;
    const measure = () => {
      // Page-relative top: the viewport-relative one shrinks as the page scrolls and would inflate the height.
      const top = element.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(CANVAS_MIN_HEIGHT, Math.round(window.innerHeight - top - CANVAS_BOTTOM_GAP)));
    };
    measure();
    window.addEventListener('resize', measure);
    // The canvas can be pushed down after mount (banner, late layout): re-measure when the page body changes size.
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure);
    observer?.observe(document.body);
    return () => {
      window.removeEventListener('resize', measure);
      observer?.disconnect();
    };
  }, [element]);
  return height;
};

export default useCanvasHeight;
