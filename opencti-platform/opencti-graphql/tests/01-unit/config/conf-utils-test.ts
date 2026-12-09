import { describe, expect, it } from 'vitest';
import { platformBuildCommit, platformBuildVersion } from '../../../src/config/conf-utils';

describe('platformBuildVersion', () => {
  it('should keep the release version without a build commit', () => {
    expect(platformBuildVersion('7.261119.0', undefined)).toBe('7.261119.0');
    expect(platformBuildVersion('7.261119.0', '')).toBe('7.261119.0');
    expect(platformBuildVersion('7.261119.0', '   ')).toBe('7.261119.0');
  });

  it('should suffix the short commit of a rolling build', () => {
    expect(platformBuildVersion('7.261119.0', '32226a6f0b3c4e5d6a7b8c9d0e1f2a3b4c5d6e7f')).toBe('7.261119.0-dev.32226a6');
    expect(platformBuildVersion('7.261119.0', ' 32226A6 ')).toBe('7.261119.0-dev.32226a6');
  });

  it('should ignore a value that is not a commit', () => {
    expect(platformBuildVersion('7.261119.0', 'rolling')).toBe('7.261119.0');
    expect(platformBuildVersion('7.261119.0', 'abc')).toBe('7.261119.0');
    expect(platformBuildVersion('7.261119.0', '7.261120.0')).toBe('7.261119.0');
  });
});

describe('platformBuildCommit', () => {
  it('should return the normalized commit', () => {
    expect(platformBuildCommit(' 32226A6F0B3C4E5D6A7B8C9D0E1F2A3B4C5D6E7F ')).toBe('32226a6f0b3c4e5d6a7b8c9d0e1f2a3b4c5d6e7f');
  });

  it('should return null when there is no commit', () => {
    expect(platformBuildCommit(undefined)).toBeNull();
    expect(platformBuildCommit('')).toBeNull();
    expect(platformBuildCommit('rolling')).toBeNull();
  });
});
