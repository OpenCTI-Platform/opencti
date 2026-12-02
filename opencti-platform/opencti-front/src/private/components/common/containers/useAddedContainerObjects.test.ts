import { describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useAddedContainerObjects, { ContainerStixCoreObjects } from './useAddedContainerObjects';

interface Props {
  containerObjects: ContainerStixCoreObjects;
  open: boolean;
}

const objects = (...ids: string[]) => ids.map((id) => ({ node: { id } }));

const renderAdded = (initialProps: Props) => renderHook(
  ({ containerObjects, open }: Props) => useAddedContainerObjects(containerObjects, open),
  { initialProps },
);

describe('useAddedContainerObjects', () => {
  it('starts from the objects of the container', () => {
    const { result } = renderAdded({ containerObjects: objects('x', 'y'), open: false });

    expect(Object.keys(result.current.addedStixCoreObjects)).toEqual(['x', 'y']);
  });

  it('no longer shows as added an object removed from the container while the drawer was closed', () => {
    // A mapping of X is deleted, or X is removed from its row: the drawer stays mounted, closed
    const { result, rerender } = renderAdded({ containerObjects: objects('x', 'y'), open: true });
    rerender({ containerObjects: objects('x', 'y'), open: false });
    rerender({ containerObjects: objects('y'), open: false });

    rerender({ containerObjects: objects('y'), open: true });

    expect(result.current.addedStixCoreObjects).not.toHaveProperty('x');
    expect(result.current.addedStixCoreObjects).toHaveProperty('y');
  });

  it('shows as added an object added to the container while the drawer was closed', () => {
    const { result, rerender } = renderAdded({ containerObjects: objects('y'), open: false });
    rerender({ containerObjects: objects('x', 'y'), open: false });

    rerender({ containerObjects: objects('x', 'y'), open: true });

    expect(result.current.addedStixCoreObjects).toHaveProperty('x');
  });

  it('keeps the toggles of the current opening while the drawer stays open', () => {
    const { result, rerender } = renderAdded({ containerObjects: objects('y'), open: true });

    act(() => result.current.markAsAdded({ id: 'x' }));
    act(() => result.current.markAsRemoved({ id: 'y' }));
    // The container query refreshes while the drawer is open
    rerender({ containerObjects: objects('y'), open: true });

    expect(result.current.addedStixCoreObjects).toHaveProperty('x');
    expect(result.current.addedStixCoreObjects).not.toHaveProperty('y');
    expect(result.current.addedStixCoreObjectsRef.current).toBe(result.current.addedStixCoreObjects);
  });
});
