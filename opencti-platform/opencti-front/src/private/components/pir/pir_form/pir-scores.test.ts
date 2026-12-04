import { describe, expect, it } from 'vitest';
import { nextScores, splitScores } from './pir-scores';

describe('PIR scores', () => {
  describe('splitScores', () => {
    it('splits 100 evenly, the first ones taking the rest', () => {
      expect(splitScores(1)).toEqual([100]);
      expect(splitScores(2)).toEqual([50, 50]);
      expect(splitScores(3)).toEqual([34, 33, 33]);
      expect(splitScores(6)).toEqual([17, 17, 17, 17, 16, 16]);
    });

    it('always sums to 100', () => {
      for (let count = 1; count <= 100; count += 1) {
        const scores = splitScores(count);
        expect(scores).toHaveLength(count);
        expect(scores.reduce((sum, score) => sum + score, 0)).toBe(100);
      }
    });

    it('gives nothing for no rule', () => {
      expect(splitScores(0)).toEqual([]);
    });
  });

  describe('nextScores', () => {
    it('re-splits every score while the user has not edited one', () => {
      expect(nextScores([100, undefined], false)).toEqual([50, 50]);
      expect(nextScores([50, 50, undefined], false)).toEqual([34, 33, 33]);
      // A rule removed: the others share 100 again.
      expect(nextScores([34, 33], false)).toEqual([50, 50]);
    });

    it('keeps the scores once one was edited, a new rule getting 100/n of the new count', () => {
      expect(nextScores([70, 30, undefined], true)).toEqual([70, 30, 33]);
      expect(nextScores([70, undefined], true)).toEqual([70, 50]);
      // A rule removed: nothing moves.
      expect(nextScores([70], true)).toEqual([70]);
    });

    it('never gives a new rule less than 1', () => {
      const scores = nextScores([...Array.from({ length: 300 }, () => 1), undefined], true);
      expect(scores[300]).toBe(1);
    });
  });
});
