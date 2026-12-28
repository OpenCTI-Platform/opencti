import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import PirScore from './PirScore';

// The chart does not render in the tests.
vi.mock('./PirRadialScore', () => ({ default: ({ value }: { value: number }) => <span>{`chart ${value}`}</span> }));

const criteria = [
  { id: 'a', name: 'Ransomware targeting finance' },
  { id: 'b', name: 'Ransomware by technique' },
  { id: 'c', name: 'Reported ransomware' },
];

describe('Component: PirScore', () => {
  it('explains the score on hover with the criteria matched, each once', async () => {
    const explanations = ['a', 'b', 'a', 'removed'].map((id) => ({ criterion: { id } }));
    const { user } = testRender(
      <PirScore
        score={67}
        explanations={explanations}
        criteria={criteria}
      />,
    );

    await user.hover(screen.getByText('chart 67'));

    expect((await screen.findAllByText('Score 67: matched 2 of 3 criteria')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('Ransomware targeting finance')).not.toHaveLength(0);
    expect(screen.getAllByText('Ransomware by technique')).not.toHaveLength(0);
    expect(screen.queryByText('Reported ransomware')).not.toBeInTheDocument();
  });
});
