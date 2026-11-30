import { afterEach, describe, expect, it } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import useTopModalPortalHost from './useTopModalPortalHost';

const nextFrame = () => new Promise((resolve) => {
  requestAnimationFrame(resolve);
});

// The markup MUI renders for an open temporary Drawer and Dialog, with the transition
// styles set by hand: jsdom runs no CSS transition.
const addDrawer = (transform: string) => {
  const root = document.createElement('div');
  root.className = 'MuiDrawer-root MuiDrawer-modal MuiModal-root';
  const paper = document.createElement('div');
  paper.className = 'MuiDrawer-paper';
  paper.style.transform = transform;
  root.appendChild(paper);
  document.body.appendChild(root);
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
  document.body.appendChild(root);
  return { root, container, paper };
};

describe('useTopModalPortalHost', () => {
  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('should keep the host under body while a drawer slides in, and move it in once the transition ends', async () => {
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(document.body);

    const { paper } = addDrawer('translateX(100%)');
    await act(nextFrame);
    expect(host.parentElement).toBe(document.body);

    act(() => {
      paper.style.transform = 'none';
      paper.dispatchEvent(new Event('transitionend', { bubbles: true }));
    });
    await waitFor(() => expect(host.parentElement).toBe(paper));
  });

  it('should move the host back under body as soon as the drawer starts closing', async () => {
    const { paper, root } = addDrawer('none');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(paper);

    // Slide sets the exit transform first; the modal is unmounted once the transition ends.
    act(() => {
      paper.style.transform = 'translateX(100%)';
    });
    await waitFor(() => expect(host.parentElement).toBe(document.body));
    expect(root.isConnected).toBe(true);
    // The same element moved: the portal content and its state are kept.
    expect(result.current.host).toBe(host);
  });

  it('should place the host in the dialog paper, and leave it when the dialog starts fading out', async () => {
    const { container, paper } = addDialog('1');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(paper);

    act(() => {
      container.style.opacity = '0';
    });
    await waitFor(() => expect(host.parentElement).toBe(document.body));
  });

  it('should move the host into the modal left on top when the top one is hidden', async () => {
    const drawer = addDrawer('none');
    const dialog = addDialog('1');
    const { result } = renderHook(() => useTopModalPortalHost(true));
    const { host } = result.current;
    expect(host.parentElement).toBe(dialog.paper);

    act(() => {
      dialog.root.setAttribute('aria-hidden', 'true');
    });
    await waitFor(() => expect(host.parentElement).toBe(drawer.paper));
    expect(host.hasAttribute('aria-hidden')).toBe(false);
  });

  it('should not follow modals while inactive', async () => {
    const { result } = renderHook(() => useTopModalPortalHost(false));
    const { host } = result.current;
    addDrawer('none');
    await act(nextFrame);
    expect(host.parentElement).toBe(document.body);
  });
});
