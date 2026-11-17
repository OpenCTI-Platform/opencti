import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender from '../../../../../utils/tests/test-render';
import HeatmapLegend from './HeatmapLegend';

describe('HeatmapLegend', () => {
  it('is an image named after the scale, with its end labels and caption', () => {
    testRender(<HeatmapLegend max={7} />);
    const legend = screen.getByRole('img', { name: 'Technique usage scale, 1 to 7' });
    expect(within(legend).getByText('1')).toBeInTheDocument();
    expect(within(legend).getByText('7')).toBeInTheDocument();
    expect(within(legend).getByText('Technique usage (low → high)')).toBeInTheDocument();
  });

  it('keeps its highest score three digits wide, so a score growing from 7 to 12 moves nothing after it', () => {
    testRender(<HeatmapLegend max={7} />);
    expect(screen.getByText('7').style.minWidth).toBe('1.8em');
  });

  it('shows one swatch per heat stop', () => {
    testRender(<HeatmapLegend max={7} />);
    const legend = screen.getByRole('img', { name: 'Technique usage scale, 1 to 7' });
    expect(legend.querySelectorAll('[data-heat-stop]')).toHaveLength(5);
  });

  it('shows the given title and names the scale with the given label', () => {
    testRender(<HeatmapLegend max={4} title="Procedures (low → high)" scaleLabel="Procedure count scale, 1 to {count}" />);
    expect(screen.getByText('Procedures (low → high)')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Procedure count scale, 1 to 4' })).toBeInTheDocument();
  });
});
