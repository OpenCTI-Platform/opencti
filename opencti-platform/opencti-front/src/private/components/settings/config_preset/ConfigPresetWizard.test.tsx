import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import ConfigPresetWizard from './ConfigPresetWizard';

describe('ConfigPresetWizard', () => {
  const onClose = vi.fn();

  beforeEach(() => {
    onClose.mockReset();
  });

  it('shows the import steps by default, inside the dialog', () => {
    const { relayEnv } = testRender(<ConfigPresetWizard onClose={onClose} />);
    expect(screen.getByText('Quick Start - Platform Setup')).toBeInTheDocument();
    // The step is derived from the import session of the user
    expect(relayEnv.mock.getAllOperations().map((operation) => operation.request.node.operation.name)).toEqual(['ConfigPresetImportWizardQuery', 'ConfigPresetImportWizardRunningQuery']);
  });

  it('renders the step it is given instead of the welcome choices', () => {
    testRender(<ConfigPresetWizard onClose={onClose}><div>Upload step</div></ConfigPresetWizard>);
    expect(screen.getByText('Upload step')).toBeInTheDocument();
    expect(screen.queryByTestId('config-preset-wizard-import')).not.toBeInTheDocument();
  });

  it('closes with its X and writes nothing: the skip belongs to the toast the bootstrap wizard leaves', async () => {
    const { user, relayEnv } = testRender(<ConfigPresetWizard onClose={onClose}><div /></ConfigPresetWizard>);
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes on Escape as with the X', async () => {
    const { user, relayEnv } = testRender(<ConfigPresetWizard onClose={onClose}><div /></ConfigPresetWizard>);
    await user.keyboard('{Escape}');
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes on a click outside the dialog as with the X', async () => {
    const { user } = testRender(<ConfigPresetWizard onClose={onClose}><div /></ConfigPresetWizard>);
    await user.click(document.querySelector('.MuiBackdrop-root')!);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('does not close on a click inside the dialog', async () => {
    const { user } = testRender(<ConfigPresetWizard onClose={onClose}><div>Upload step</div></ConfigPresetWizard>);
    await user.click(screen.getByText('Upload step'));
    expect(onClose).not.toHaveBeenCalled();
  });
});
