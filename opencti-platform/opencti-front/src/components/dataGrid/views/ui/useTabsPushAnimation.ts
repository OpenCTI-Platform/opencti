import { useLayoutEffect, useRef } from 'react';

const DURATION_MS = 200;
const ENTER_OFFSET_PX = 32;

type Snapshot = { ids: string[]; rects: Map<string, DOMRect>; nodes: Map<string, HTMLElement> };

const canAnimate = () => typeof HTMLElement !== 'undefined'
  && typeof HTMLElement.prototype.animate === 'function'
  && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

const animate = (element: HTMLElement, keyframes: Keyframe[], options: KeyframeAnimationOptions = {}) => (
  element.animate(keyframes, { duration: DURATION_MS, easing: 'ease-out', ...options })
);

/**
 * The row of tabs, pushed to the left: when a view joins the row and another one leaves it (the row is full), the tabs slide
 * to their new place, the view that leaves slides out to the left and fades, and the new tab comes in from the right. That shows
 * the user where the tab went, without making the row scroll. Nothing moves when a tab is only closed or moved by the user,
 * or when the user prefers reduced motion (the message that tells the tab was closed is still there).
 *
 * Give each tab to `registerTab`, and the element that holds the tabs to `containerRef`.
 */
const useTabsPushAnimation = (tabIds: string[]) => {
  const containerRef = useRef<HTMLElement | null>(null);
  const tabs = useRef(new Map<string, HTMLElement>());
  const previous = useRef<Snapshot | undefined>(undefined);

  const registerTab = (viewId: string) => (element: HTMLElement | null) => {
    if (element) tabs.current.set(viewId, element);
    else tabs.current.delete(viewId);
  };

  // After every render, so that the places the tabs had are the ones of the render before
  useLayoutEffect(() => {
    const rects = new Map<string, DOMRect>();
    tabs.current.forEach((element, viewId) => rects.set(viewId, element.getBoundingClientRect()));
    const before = previous.current;
    previous.current = { ids: tabIds, rects, nodes: new Map(tabs.current) };
    if (!before || !canAnimate()) return;

    const left = before.ids.filter((id) => !tabIds.includes(id));
    const joined = tabIds.filter((id) => !before.ids.includes(id));
    if (left.length === 0 || joined.length === 0) return;

    tabIds.forEach((viewId) => {
      const element = tabs.current.get(viewId);
      const after = rects.get(viewId);
      const was = before.rects.get(viewId);
      if (!element || !after) return;
      if (!was) {
        animate(element, [{ transform: `translateX(${ENTER_OFFSET_PX}px)`, opacity: 0 }, { transform: 'none', opacity: 1 }]);
      } else if (was.left !== after.left) {
        animate(element, [{ transform: `translateX(${was.left - after.left}px)` }, { transform: 'none' }]);
      }
    });

    // The tab that leaves is not in the row any more: a copy of it slides out
    const container = containerRef.current;
    const containerRect = container?.getBoundingClientRect();
    left.forEach((viewId) => {
      const node = before.nodes.get(viewId);
      const was = before.rects.get(viewId);
      if (!container || !containerRect || !node || !was) return;
      const ghost = node.cloneNode(true) as HTMLElement;
      ghost.querySelectorAll('[id]').forEach((child) => child.removeAttribute('id'));
      ghost.removeAttribute('id');
      ghost.setAttribute('aria-hidden', 'true');
      ghost.setAttribute('inert', '');
      Object.assign(ghost.style, {
        position: 'absolute',
        left: `${was.left - containerRect.left}px`,
        top: `${was.top - containerRect.top}px`,
        margin: '0',
        pointerEvents: 'none',
      });
      container.appendChild(ghost);
      const remove = () => ghost.remove();
      const animation = animate(ghost, [{ transform: 'none', opacity: 1 }, { transform: `translateX(${-was.width}px)`, opacity: 0 }], { fill: 'forwards' });
      animation.onfinish = remove;
      setTimeout(remove, DURATION_MS * 2);
    });
  });

  return { containerRef, registerTab };
};

export default useTabsPushAnimation;
