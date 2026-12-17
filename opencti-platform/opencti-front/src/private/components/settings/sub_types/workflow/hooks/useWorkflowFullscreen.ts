import { MutableRefObject, useEffect, useRef, useState } from 'react';
import { useTheme } from '@mui/material/styles';
import { useReactFlow } from 'reactflow';
import useGraphFullscreen, { OVERLAY_POPUP_Z_INDEX } from '../../../../../../components/graph/utils/useGraphFullscreen';

// fitView knows nothing of the top-left panel: room is left on every side so the initial node never ends up under it
export const fitViewOptions = { padding: 0.12 };

/**
 * Full screen of the workflow editor: the editor container is laid over the window (see
 * useGraphFullscreen) and the canvas follows it. Must be called under the ReactFlow provider.
 * `popupZIndex` is the layer the drawers and menus the editor opens must use to show over the overlay.
 */
const useWorkflowFullscreen = (rootRef: MutableRefObject<HTMLElement | null>, hasNodes: boolean) => {
  const theme = useTheme();
  const { fitView } = useReactFlow();
  const [isFullscreen, setIsFullscreen] = useState(false);
  const { toggle, exit } = useGraphFullscreen(rootRef, isFullscreen, setIsFullscreen, theme.palette.background.default);

  // Without the browser full screen (refused or unavailable), the overlay is left with Escape too.
  // The drawers, dialogs and menus close first: they stop the key or mark it handled.
  useEffect(() => {
    if (!isFullscreen) return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented && !document.fullscreenElement) exit();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isFullscreen, exit]);

  // The canvas follows its container: refit once the new size is applied (not on the first render,
  // ReactFlow fits itself). The browser resizes the window after the state change when it goes full
  // screen natively, so the refit also follows the browser's own full-screen events.
  // fitView is read through a ref: ReactFlow hands out a new one once its zoom is ready, and that
  // must not count as a toggle (it would refit later, on an unrelated resize, and drop the user's pan and zoom).
  const fitViewRef = useRef(fitView);
  fitViewRef.current = fitView;
  const previousIsFullscreen = useRef(isFullscreen);
  const pendingResizeRefit = useRef(false);
  useEffect(() => {
    let frame = 0;
    const refit = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => fitViewRef.current(fitViewOptions));
    };
    if (previousIsFullscreen.current !== isFullscreen) {
      previousIsFullscreen.current = isFullscreen;
      pendingResizeRefit.current = true;
      refit();
    }
    document.addEventListener('fullscreenchange', refit);
    return () => {
      document.removeEventListener('fullscreenchange', refit);
      cancelAnimationFrame(frame);
    };
  }, [isFullscreen]);

  // The first refit can run before ReactFlow has measured its new container: fit again once the
  // container's size really changed after a toggle.
  useEffect(() => {
    const root = rootRef.current;
    if (!root || typeof ResizeObserver === 'undefined') return undefined;
    let frame = 0;
    const observer = new ResizeObserver(() => {
      if (!pendingResizeRefit.current) return;
      pendingResizeRefit.current = false;
      cancelAnimationFrame(frame);
      // two frames: ReactFlow's own observer must record the new size before fitView reads it
      frame = requestAnimationFrame(() => {
        frame = requestAnimationFrame(() => fitViewRef.current(fitViewOptions));
      });
    });
    observer.observe(root);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [rootRef]);

  // The full-screen control lives in the panel of a non-empty workflow: emptied (reset, last status
  // removed), the editor leaves full screen rather than keep an overlay with no way out.
  useEffect(() => {
    if (isFullscreen && !hasNodes) exit();
  }, [isFullscreen, hasNodes, exit]);

  return {
    isFullscreen,
    toggle,
    popupZIndex: isFullscreen ? OVERLAY_POPUP_Z_INDEX : undefined,
  };
};

export default useWorkflowFullscreen;
