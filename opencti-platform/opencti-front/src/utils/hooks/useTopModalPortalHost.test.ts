import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useTopModalPortalHost from './useTopModalPortalHost';

// Frames are run by hand: the hook places its host once per animation frame, and a
// test must not depend on when, or whether, the shared jsdom of the worker runs them.
let frames: FrameRequestCallback[] = [];
const addedNodes: HTMLElement[] = [];

// Lets the mutation observers queue their frame, then runs the queued frames.
const flushFrames = async () => {
  await act(async () => {
    await Promise.resolve();
    const pending = frames;
    frames = [];
    pending.forEach((callback) => callback(0));
  });
};

const addModal = (root: HTMLElement) => {
  document.body.appendChild(root);
  addedNodes.push(root);
};

// The markup MUI renders for an open temporary Drawer and Dialog, with the transition
// styles set by hand: jsdom runs no CSS transition.
const addDrawer = (transform: string) => {
  const root = document.createElement('div');
  root.className = 'MuiDrawer-root MuiDrawer-modal MuiModal-root';
  const paper = document.createElement('div');
  paper.className = 'MuiDrawer-paper';
  paper.style.transform = transform;
  root.appendChild(paper);
  addModal(root);
  return { root, paper };
};

const addDialog = (opacity: string) => {
  const root = document.createElement('div');
  root.className = 'MuiDialog-root MuiModal-root';
  const container = document.createElement('div');
  container.className = 'MuiDialog-container';
  container.style.opacity = opacity;
  const paper = document.createElement('div');
  paper.className = 'MuiDialog-paper';
  paper.setAttribute('role', 'dialog');
  container.appendChild(paper);
  root.appendChild(container);
  addModal(root);
  return { root, container, paper };
};

describe('useTopModalPortalHost', () => {
  beforeEach(() => {
    frames = [];
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((callback) => {
      frames.push(callback);
      return frames.length;
    });
    vi.spyOn(window, 'cancelAnimationFrame').mockImplementation(() => {});
  });

  afterEach(() => {
    addedNodes.splice(0).forEach((node) => node.remove());
    vi.restoreAllMocks();
  });

  it('should keep the host under body while a drawer slides in, and move it in once the transition ends', async () => {
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(document.body);

    const { paper } = addDrawer('translateX(100%)');
    await flushFrames();
    expect(host.parentElement).toBe(document.body);

    paper.style.transform = 'none';
    paper.dispatchEvent(new Event('transitionend', { bubbles: true }));
    await flushFrames();
    expect(host.parentElement).toBe(paper);
  });

  it('should move the host back under body as soon as the drawer starts closing', async () => {
    const { paper, root } = addDrawer('none');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(paper);

    // Slide sets the exit transform first; the modal is unmounted once the transition ends.
    paper.style.transform = 'translateX(100%)';
    await flushFrames();
    expect(host.parentElement).toBe(document.body);
    expect(root.isConnected).toBe(true);
    // The same element moved: the portal content and its state are kept.
    expect(result.current.host).toBe(host);
  });

  it('should place the host in the dialog paper, and leave it when the dialog starts fading out', async () => {
    const { container, paper } = addDialog('1');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(paper);

    container.style.opacity = '0';
    await flushFrames();
    expect(host.parentElement).toBe(document.body);
  });

  it('should move the host into the modal left on top when the top one is hidden', async () => {
    const drawer = addDrawer('none');
    const dialog = addDialog('1');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(dialog.paper);

    dialog.root.setAttribute('aria-hidden', 'true');
    await flushFrames();
    expect(host.parentElement).toBe(drawer.paper);
    expect(host.hasAttribute('aria-hidden')).toBe(false);
  });

  it('should not follow modals while inactive', async () => {
    const { result } = renderHook(() => useTopModalPortalHost(false));
    const { host } = result.current;
    addDrawer('none');
    await flushFrames();
    expect(frames).toHaveLength(0);
    expect(host.parentElement).toBe(document.body);
  });
});
