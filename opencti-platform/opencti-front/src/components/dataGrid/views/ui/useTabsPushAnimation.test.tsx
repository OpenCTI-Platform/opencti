import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/react';
import useTabsPushAnimation from './useTabsPushAnimation';

const Row = ({ tabIds }: { tabIds: string[] }) => {
  const { containerRef, registerTab } = useTabsPushAnimation(tabIds);
  return (
    <div ref={containerRef as React.RefObject<HTMLDivElement>} data-testid="row">
      {tabIds.map((id) => <span key={id} ref={registerTab(id)} data-tab-id={id} id={`tab-${id}`}>{id}</span>)}
    </div>
  );
};

describe('useTabsPushAnimation', () => {
  const animate = vi.fn();
  const animations = () => animate.mock.calls.map(([keyframes]) => keyframes);

  beforeEach(() => {
    animate.mockReset();
    animate.mockReturnValue({});
    HTMLElement.prototype.animate = animate as unknown as HTMLElement['animate'];
    // A tab is 100px wide, and is where its place in the row puts it
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function rect(this: HTMLElement) {
      const index = Array.from(document.querySelectorAll('[data-tab-id]')).indexOf(this);
      return { left: Math.max(index, 0) * 100, top: 0, width: 100, height: 30, right: 0, bottom: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    // @ts-expect-error removed to leave the other tests as they were
    delete HTMLElement.prototype.animate;
  });

  const full = ['default', 'v1', 'v2', 'v3', 'v4'];

  it('slides the tabs to the left, brings the new one in and slides out a copy of the one that leaves', () => {
    const { rerender, getByTestId } = render(<Row tabIds={full} />);
    expect(animate).not.toHaveBeenCalled();
    rerender(<Row tabIds={['default', 'v2', 'v3', 'v4', 'v5']} />);
    const keyframes = animations();
    // v2, v3 and v4 move one place to the left, v5 comes in, the copy of v1 slides out
    expect(keyframes.filter((frames) => frames[0].transform === 'translateX(100px)')).toHaveLength(3);
    expect(keyframes.some((frames) => frames[0].opacity === 0 && frames[1].opacity === 1)).toBe(true);
    expect(keyframes.some((frames) => frames[1].transform === 'translateX(-100px)' && frames[1].opacity === 0)).toBe(true);
    const ghost = getByTestId('row').querySelector('[aria-hidden="true"]');
    expect(ghost?.textContent).toEqual('v1');
    expect(ghost?.hasAttribute('id')).toBe(false);
  });

  it('does not move anything when a tab is only added, closed or moved', () => {
    const { rerender } = render(<Row tabIds={['default', 'v1', 'v2']} />);
    rerender(<Row tabIds={['default', 'v1', 'v2', 'v3']} />);
    rerender(<Row tabIds={['default', 'v2', 'v3']} />);
    rerender(<Row tabIds={['default', 'v3', 'v2']} />);
    expect(animate).not.toHaveBeenCalled();
  });

  it('does not move anything when the user prefers reduced motion', () => {
    window.matchMedia = vi.fn().mockReturnValue({ matches: true }) as unknown as typeof window.matchMedia;
    const { rerender } = render(<Row tabIds={full} />);
    rerender(<Row tabIds={['default', 'v2', 'v3', 'v4', 'v5']} />);
    expect(animate).not.toHaveBeenCalled();
    // @ts-expect-error removed to leave the other tests as they were
    delete window.matchMedia;
  });
});
