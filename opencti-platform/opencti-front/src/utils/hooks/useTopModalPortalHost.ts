import { useCallback, useEffect, useState } from 'react';
import { fdsLayerClass } from '../fdsLayer';

/**
 * The element an open MUI Drawer or Dialog keeps focus inside. While one is open, its
 * focus trap pulls back any focus that leaves this element, and the modal manager sets
 * `aria-hidden` on everything else under `<body>`.
 *
 * Out of scope: the design system Dialog centres its panel with a CSS translate, which
 * would make a fixed-position child follow the panel instead of the viewport.
 */
const MODAL_CONTENT_SELECTOR = [
  'body > .MuiDrawer-modal > .MuiDrawer-paper',
  'body > .MuiDialog-root > .MuiDialog-container',
].join(', ');

const hasTransform = (value: string) => value !== '' && value !== 'none';

/**
 * A fixed-position child of an element that carries a transform is placed against that
 * element, not the viewport. Moving in or out while the modal slides or fades would make
 * the child move or fade along with it.
 */
const isInTransition = (element: HTMLElement) => {
  if (element.style.opacity === '0' || hasTransform(element.style.transform)) {
    return true;
  }
  const computed = window.getComputedStyle(element);
  return hasTransform(computed.transform) || (computed.opacity !== '' && Number(computed.opacity) < 1);
};

/**
 * Where to put the host inside the content: the element carrying `role="dialog"` and
 * `aria-modal`, as screen readers can limit navigation to it. The shared Drawer sets them
 * on the drawer paper itself; a MUI Dialog on its paper, inside the container. The dialog
 * paper carries no transform (the fade is on the container), so fixed children of it are
 * still placed against the viewport.
 */
const getModalSurface = (content: HTMLElement) => content.querySelector<HTMLElement>(':scope > .MuiDialog-paper') ?? content;

const findTopModalSurface = (): HTMLElement | null => {
  const contents = Array.from(document.querySelectorAll<HTMLElement>(MODAL_CONTENT_SELECTOR));
  for (let index = contents.length - 1; index >= 0; index -= 1) {
    const content = contents[index];
    const modalRoot = content.parentElement;
    if (modalRoot && modalRoot.getAttribute('aria-hidden') !== 'true' && !modalRoot.classList.contains('MuiModal-hidden')) {
      return isInTransition(content) ? null : getModalSurface(content);
    }
  }
  return null;
};

const placeHost = (host: HTMLElement) => {
  const parent = findTopModalSurface() ?? document.body;
  if (host.parentElement !== parent) {
    parent.appendChild(host);
  }
  if (parent !== document.body) {
    // Set by the modal manager while the host still sat directly under <body>.
    host.removeAttribute('aria-hidden');
  }
};

/**
 * Returns a container for a portal that has to stay reachable by keyboard and announced
 * to screen readers while a MUI Drawer or Dialog is open, such as the global message.
 *
 * While `active`, the container is moved into the topmost open Drawer or Dialog, and back
 * under `<body>` when that modal closes. The container is moved, never recreated, so the
 * portal content keeps its state (a snackbar keeps its auto-hide timer).
 *
 * `place` re-runs the placement right away, for a caller about to show content before its
 * next render.
 */
const useTopModalPortalHost = (active: boolean) => {
  const [host] = useState(() => {
    const element = document.createElement('div');
    // No box of its own: it must not become a flex item or take a gap in the modal.
    element.style.display = 'contents';
    // Inside a drawer the elevation tokens are the drawer's; restore the page's ones.
    element.className = fdsLayerClass(0);
    return element;
  });

  useEffect(() => {
    document.body.appendChild(host);
    return () => {
      host.remove();
    };
  }, [host]);

  useEffect(() => {
    if (!active) {
      return undefined;
    }
    placeHost(host);
    // Style changes can come at every frame on a busy page: place once per frame, before paint.
    let frame: number | null = null;
    const schedule = () => {
      // Removed along with the modal it was in: put back at once, not a frame later with nothing shown.
      if (!host.isConnected) {
        placeHost(host);
      }
      if (frame === null) {
        frame = window.requestAnimationFrame(() => {
          frame = null;
          placeHost(host);
        });
      }
    };
    // Modals are portaled as direct children of <body>.
    const modalObserver = new MutationObserver(schedule);
    modalObserver.observe(document.body, { childList: true });
    // A modal starts closing (style), is hidden or uncovers another one (aria-hidden, class).
    const stateObserver = new MutationObserver(schedule);
    stateObserver.observe(document.body, { subtree: true, attributes: true, attributeFilter: ['aria-hidden', 'class', 'style'] });
    // A modal finished opening: no attribute changes when its transition ends.
    document.addEventListener('transitionend', schedule, true);
    return () => {
      if (frame !== null) {
        window.cancelAnimationFrame(frame);
      }
      modalObserver.disconnect();
      stateObserver.disconnect();
      document.removeEventListener('transitionend', schedule, true);
    };
  }, [active, host]);

  const place = useCallback(() => placeHost(host), [host]);

  return { host, place };
};

export default useTopModalPortalHost;
