import { describe, expect, it, vi } from 'vitest';
import { elTimed } from '../../../src/database/engine';

describe('elTimed', () => {
  it('returns the result of the call and gives its duration to the callback', async () => {
    const onDone = vi.fn();

    const result = await elTimed(async () => 'found', onDone);

    expect(result).toBe('found');
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(onDone.mock.calls[0][0]).toBeGreaterThanOrEqual(0);
  });

  it('gives the duration of a failed call to the callback, then rethrows its error', async () => {
    const onDone = vi.fn();

    await expect(elTimed(() => Promise.reject(new Error('down')), onDone)).rejects.toThrow('down');

    expect(onDone).toHaveBeenCalledTimes(1);
  });
});
