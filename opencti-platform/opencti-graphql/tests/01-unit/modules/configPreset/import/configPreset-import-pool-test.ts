import { afterEach, describe, expect, it, vi } from 'vitest';
import { runConfigPresetImportPool } from '../../../../../src/modules/configPreset/import/configPreset-import-pool';

const tick = () => new Promise((resolve) => {
  setTimeout(resolve, 1);
});
const range = (n: number) => Array.from({ length: n }, (_, i) => i);

// processItem that records when each item starts and ends, and how many run at once
const tracker = (delayOf: (index: number) => number = () => 1) => {
  const events: string[] = [];
  let running = 0;
  let maxRunning = 0;
  const processItem = async (index: number) => {
    running += 1;
    maxRunning = Math.max(maxRunning, running);
    events.push(`start ${index}`);
    await new Promise((resolve) => {
      setTimeout(resolve, delayOf(index));
    });
    events.push(`end ${index}`);
    running -= 1;
  };
  return { events, processItem, maxRunning: () => maxRunning };
};

describe('Config preset import: the pool of a family', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('runs every item, never more than the concurrency at once, started in order', async () => {
    const { events, processItem, maxRunning } = tracker();
    await runConfigPresetImportPool(range(20), 4, (i) => `key-${i}`, () => false, processItem);
    expect(maxRunning()).toBe(4);
    expect(events.filter((e) => e.startsWith('start'))).toEqual(range(20).map((i) => `start ${i}`));
    expect(events.filter((e) => e.startsWith('end'))).toHaveLength(20);
  });

  it('runs one item at a time with a concurrency of 1: each starts after the one before ended', async () => {
    const { events, processItem } = tracker((i) => 3 - i);
    await runConfigPresetImportPool(range(3), 1, (i) => `key-${i}`, () => false, processItem);
    expect(events).toEqual(['start 0', 'end 0', 'start 1', 'end 1', 'start 2', 'end 2']);
  });

  it('runs two items with the same key one after the other, the others go on meanwhile', async () => {
    const { events, processItem } = tracker((i) => (i === 0 ? 20 : 1));
    // 0 and 2 have the same key
    await runConfigPresetImportPool(range(4), 4, (i) => (i === 2 ? 'key-0' : `key-${i}`), () => false, processItem);
    expect(events.indexOf('start 2')).toBeGreaterThan(events.indexOf('end 0'));
    expect(events.indexOf('end 3')).toBeLessThan(events.indexOf('end 0'));
  });

  it('runs an item after the one with the same key failed', async () => {
    const started: number[] = [];
    const run = runConfigPresetImportPool([0, 1], 2, () => 'same', () => false, async (index) => {
      started.push(index);
      if (index === 0) {
        throw new Error('first failed');
      }
    });
    await expect(run).rejects.toThrow('first failed');
    expect(started).toEqual([0, 1]);
  });

  it('starts no item once it must stop, and lets the running ones finish', async () => {
    let stop = false;
    const { events, processItem } = tracker((i) => (i === 1 ? 10 : 1));
    await runConfigPresetImportPool(range(10), 2, (i) => `key-${i}`, () => stop, async (index) => {
      if (index === 2) {
        stop = true;
      }
      await processItem(index);
    });
    // 0 and 1 started, 2 started and asked to stop: nothing after 2 starts, 1 ends
    expect(events.filter((e) => e.startsWith('start'))).toEqual(['start 0', 'start 1', 'start 2']);
    expect(events).toContain('end 1');
  });

  it('starts no item after one throws, waits for the running ones, then throws its error', async () => {
    const { events, processItem } = tracker((i) => (i === 0 ? 10 : 1));
    const run = runConfigPresetImportPool(range(10), 3, (i) => `key-${i}`, () => false, async (index) => {
      if (index === 1) {
        await tick();
        throw new Error('redis down');
      }
      await processItem(index);
    });
    await expect(run).rejects.toThrow('redis down');
    expect(events).toContain('end 0');
    expect(events.filter((e) => e.startsWith('start')).length).toBeLessThan(9);
  });
});
