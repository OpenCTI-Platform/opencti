import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../utils/tests/test-render';
import ShowMoreButton from './ShowMoreButton';

const Toggle = ({ hiddenCount }: { hiddenCount: number }) => {
  const [expanded, setExpanded] = useState(false);
  return <ShowMoreButton expanded={expanded} onToggle={() => setExpanded(!expanded)} hiddenCount={hiddenCount} />;
};

describe('ShowMoreButton', () => {
  it('should toggle between showing the hidden count and showing less', async () => {
    const { user } = testRender(<Toggle hiddenCount={3} />);

    const button = screen.getByRole('button', { name: 'Show more (3)' });
    expect(button).toHaveAttribute('aria-expanded', 'false');

    await user.click(button);
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');

    await user.click(screen.getByRole('button', { name: 'Show less' }));
    expect(screen.getByRole('button', { name: 'Show more (3)' })).toBeInTheDocument();
  });

  it('should render nothing when no item is hidden', () => {
    const onToggle = vi.fn();
    testRender(<ShowMoreButton expanded={false} onToggle={onToggle} hiddenCount={0} />);

    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});
