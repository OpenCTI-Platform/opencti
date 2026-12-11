import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../../utils/tests/test-render';
import MatrixFrequencyPanel from './MatrixFrequencyPanel';

// Holds the value as the matrix filters do, and reports each change.
const Panel = ({ initial = 1, max = 5, onChange }: { initial?: number; max?: number; onChange?: (value: number) => void }) => {
  const [value, setValue] = useState(initial);
  return (
    <MatrixFrequencyPanel
      value={value}
      max={max}
      onChange={(next) => {
        onChange?.(next);
        setValue(next);
      }}
    />
  );
};

const slider = () => screen.getByRole('slider', { name: 'Minimum frequency' });
const field = () => screen.getByRole('spinbutton', { name: 'Minimum frequency value' });

describe('MatrixFrequencyPanel', () => {
  it('draws a slider from 1 to the maximum and a number field, with the same value', () => {
    testRender(<Panel initial={2} />);
    expect(slider()).toHaveAttribute('aria-valuemin', '1');
    expect(slider()).toHaveAttribute('aria-valuemax', '5');
    expect(slider()).toHaveAttribute('aria-valuenow', '2');
    expect(field()).toHaveValue(2);
  });

  it('keeps the slider and the number field in step, both ways', async () => {
    const { user } = testRender(<Panel />);
    await user.clear(field());
    await user.type(field(), '3');
    expect(slider()).toHaveAttribute('aria-valuenow', '3');

    slider().focus();
    await user.keyboard('{ArrowRight}');
    expect(slider()).toHaveAttribute('aria-valuenow', '4');
    expect(field()).toHaveValue(4);
  });

  it('sets a typed value outside the range to the nearest end', async () => {
    const onChange = vi.fn();
    const { user } = testRender(<Panel initial={2} onChange={onChange} />);
    await user.clear(field());
    await user.type(field(), '99');
    expect(field()).toHaveValue(5);
    expect(slider()).toHaveAttribute('aria-valuenow', '5');

    await user.clear(field());
    await user.type(field(), '0');
    expect(field()).toHaveValue(1);
    expect(slider()).toHaveAttribute('aria-valuenow', '1');
    expect(onChange).toHaveBeenLastCalledWith(1);
  });

  it('rounds a typed decimal to the nearest integer', async () => {
    const { user } = testRender(<Panel />);
    await user.clear(field());
    await user.type(field(), '2.6');
    expect(field()).toHaveValue(3);
    expect(slider()).toHaveAttribute('aria-valuenow', '3');
  });

  it('lets the field be emptied while typing, and shows the value again once left', async () => {
    const onChange = vi.fn();
    const { user } = testRender(<Panel initial={3} onChange={onChange} />);
    await user.clear(field());
    expect(field()).toHaveValue(null);
    expect(onChange).not.toHaveBeenCalled();
    expect(slider()).toHaveAttribute('aria-valuenow', '3');

    await user.tab();
    expect(field()).toHaveValue(3);
  });
});
