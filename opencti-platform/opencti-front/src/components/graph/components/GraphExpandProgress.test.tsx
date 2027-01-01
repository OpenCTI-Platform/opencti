import React from 'react';
import { act, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import GraphExpandProgress, { SHOW_AFTER_MS } from './GraphExpandProgress';

const mocks = vi.hoisted(() => ({
  expandProgress: undefined as number | undefined,
}));

vi.mock('../GraphContext', () => ({
  useGraphContext: () => ({ expandProgress: mocks.expandProgress }),
}));

const waitBeforeShowing = (ms = SHOW_AFTER_MS) => act(() => {
  vi.advanceTimersByTime(ms);
});

describe('GraphExpandProgress', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mocks.expandProgress = undefined;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows nothing while an expansion is still quick', () => {
    mocks.expandProgress = 0;
    testRender(<GraphExpandProgress />);

    waitBeforeShowing(SHOW_AFTER_MS - 100);

    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
  });

  it('shows how far along a longer expansion is, as text and as a bar named by it', () => {
    mocks.expandProgress = 12;
    testRender(<GraphExpandProgress />);

    waitBeforeShowing();

    expect(screen.getByText('Adding neighbors: 12%')).toBeInTheDocument();
    expect(screen.getByRole('progressbar', { name: 'Adding neighbors: 12%' })).toHaveAttribute('aria-valuenow', '12');
  });

  it('does not read every percent aloud', () => {
    mocks.expandProgress = 12;
    testRender(<GraphExpandProgress />);

    waitBeforeShowing();

    expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'off');
  });

  it('shows an expansion that has not moved yet', () => {
    mocks.expandProgress = 0;
    testRender(<GraphExpandProgress />);

    waitBeforeShowing();

    expect(screen.getByRole('progressbar', { name: 'Adding neighbors: 0%' })).toHaveAttribute('aria-valuenow', '0');
  });

  it('follows the counter, and leaves as soon as the expansion is over', () => {
    mocks.expandProgress = 0;
    const { rerender } = testRender(<GraphExpandProgress />);
    waitBeforeShowing();

    mocks.expandProgress = 41;
    rerender(<GraphExpandProgress />);
    expect(screen.getByText('Adding neighbors: 41%')).toBeInTheDocument();

    mocks.expandProgress = undefined;
    rerender(<GraphExpandProgress />);
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
  });

  it('waits again before showing the next expansion', () => {
    mocks.expandProgress = 0;
    const { rerender } = testRender(<GraphExpandProgress />);
    waitBeforeShowing();
    mocks.expandProgress = undefined;
    rerender(<GraphExpandProgress />);

    mocks.expandProgress = 0;
    rerender(<GraphExpandProgress />);

    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
  });
});
