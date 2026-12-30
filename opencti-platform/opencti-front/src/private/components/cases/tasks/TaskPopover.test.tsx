import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import TaskPopover from './TaskPopover';

describe('TaskPopover', () => {
  it('should only request the edit data once Update is selected', async () => {
    const { relayEnv, user } = testRender(<TaskPopover id="task-id" variant="inLine" />);
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);

    await user.click(screen.getByRole('button', { name: 'Open menu' }));
    await user.click(screen.getByRole('menuitem', { name: 'Update' }));

    expect(relayEnv.mock.getAllOperations()).toHaveLength(1);
  });
});
