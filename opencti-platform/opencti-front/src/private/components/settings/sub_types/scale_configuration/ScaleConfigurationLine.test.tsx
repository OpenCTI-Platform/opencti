import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as Yup from 'yup';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ScaleConfigurationLine, { COLOR_COMMIT_DELAY_MS } from './ScaleConfigurationLine';
import testRender from '../../../../../utils/tests/test-render';

const validation = () => Yup.object().shape({ value: Yup.number(), color: Yup.string(), label: Yup.string() });

const renderLine = (handleUpdate = vi.fn()) => {
  testRender(
    <ScaleConfigurationLine
      tick={{ value: 50, color: '#000000', label: 'Medium' }}
      tickLabel="Value"
      validation={validation}
      handleUpdate={handleUpdate}
    />,
  );
  return handleUpdate;
};

const colorInput = () => screen.getByRole('textbox', { name: /color/i });

describe('ScaleConfigurationLine colour (#20961)', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('sends the colour up once, when it rests, not on every keystroke', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const handleUpdate = renderLine();
    await user.clear(colorInput());
    await user.type(colorInput(), '#ff0000');
    expect(handleUpdate).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(COLOR_COMMIT_DELAY_MS);
    });
    expect(handleUpdate).toHaveBeenCalledTimes(1);
    expect(handleUpdate).toHaveBeenCalledWith(expect.any(Function), 'color', '#ff0000');
  });

  it('sends the colour up at once when the hex field loses focus', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const handleUpdate = renderLine();
    await user.clear(colorInput());
    await user.type(colorInput(), '#00ff00');
    await user.tab();
    expect(handleUpdate).toHaveBeenCalledTimes(1);
    expect(handleUpdate).toHaveBeenCalledWith(expect.any(Function), 'color', '#00ff00');
    act(() => {
      vi.advanceTimersByTime(COLOR_COMMIT_DELAY_MS);
    });
    expect(handleUpdate).toHaveBeenCalledTimes(1);
  });

  it('validates the new colour, not the state the update has not reached yet', async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const handleUpdate = renderLine();
    await user.clear(colorInput());
    await user.type(colorInput(), '#0000ff');
    await user.tab();
    const validate = handleUpdate.mock.calls[0][0] as () => Promise<Record<string, string>>;
    await expect(validate()).resolves.toEqual({});
  });
});
