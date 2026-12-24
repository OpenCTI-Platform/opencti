import { describe, expect, it } from 'vitest';
import { getTotalToLoad } from './graphUtils';

const objects = (loaded: number, globalCount: number) => ({ edges: Array(loaded).fill({}), pageInfo: { globalCount } });

describe('getTotalToLoad', () => {
  it('is the global count while there are pages to fetch', () => {
    expect(getTotalToLoad(objects(2, 4), true)).toBe(4);
  });

  it('is the number of objects received once there is no more page', () => {
    expect(getTotalToLoad(objects(3, 4), false)).toBe(3);
    expect(getTotalToLoad(objects(0, 1), false)).toBe(0);
  });

  it('is one while the container is not available', () => {
    expect(getTotalToLoad(null, false)).toBe(1);
    expect(getTotalToLoad(undefined, true)).toBe(1);
  });
});
