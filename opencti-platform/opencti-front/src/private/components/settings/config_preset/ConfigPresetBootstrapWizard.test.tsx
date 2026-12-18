import React from 'react';
import { act, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import useGranted from '../../../../utils/hooks/useGranted';
import useHelper from '../../../../utils/hooks/useHelper';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import ConfigPresetBootstrapWizard from './ConfigPresetBootstrapWizard';
import { RootSettings$data } from '../../../__generated__/RootSettings.graphql';

vi.mock('../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useGranted')>()),
  default: vi.fn(),
}));
vi.mock('../../../../utils/hooks/useHelper', () => ({ default: vi.fn() }));
// The dialog closed before the end (onClose) or on a finished import (onFinish): the steps are tested with the wizard
vi.mock('./ConfigPresetWizard', () => ({
  default: ({ onClose, onFinish }: { onClose: () => void; onFinish?: () => void }) => (
    <div>
      Quick Start - Platform Setup
      <button type="button" onClick={onClose}>Close the wizard</button>
      <button type="button" onClick={onFinish}>Close the finished import</button>
    </div>
  ),
}));

const pendingSettings = { platform_bootstrap_status: 'pending', platform_bootstrap_wizard_enabled: true } as unknown as RootSettings$data;

const renderWizard = (settings = pendingSettings, skipped: boolean | null = null) => testRender(
  <ConfigPresetBootstrapWizard settings={settings} />,
  { userContext: createMockUserContext({ me: { bootstrap_wizard_skipped: skipped } }) },
);

describe('ConfigPresetBootstrapWizard', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    (useGranted as Mock).mockReturnValue(true);
    (useHelper as Mock).mockReturnValue({ isFeatureEnable: (flag: string) => flag === 'CONFIG_PRESET' });
  });

  it('opens by itself for a BYPASS user on a pending platform', () => {
    renderWizard();
    expect(screen.getByText('Quick Start - Platform Setup')).toBeInTheDocument();
  });

  it('never opens for a user without BYPASS', () => {
    (useGranted as Mock).mockReturnValue(false);
    renderWizard();
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
  });

  it('does not open when the status is completed, whatever the skip', () => {
    renderWizard({ ...pendingSettings, platform_bootstrap_status: 'completed' });
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
  });

  it('does not open on an existing platform, with the flag off or with the option off', () => {
    renderWizard({ ...pendingSettings, platform_bootstrap_status: null });
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
    (useHelper as Mock).mockReturnValue({ isFeatureEnable: () => false });
    renderWizard();
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
    (useHelper as Mock).mockReturnValue({ isFeatureEnable: () => true });
    renderWizard({ ...pendingSettings, platform_bootstrap_wizard_enabled: false });
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
  });

  it('does not open when the user skipped it', () => {
    renderWizard(pendingSettings, true);
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
  });

  it('stays open when the store changes after the first render', () => {
    const { rerender } = renderWizard();
    rerender(<ConfigPresetBootstrapWizard settings={{ ...pendingSettings, platform_bootstrap_status: 'completed' }} />);
    expect(screen.getByText('Quick Start - Platform Setup')).toBeInTheDocument();
  });

  const TOAST = 'Finish setting up your platform.';
  const operationNames = (relayEnv: ReturnType<typeof renderWizard>['relayEnv']) => relayEnv.mock.getAllOperations().map((operation) => operation.request.node.operation.name);

  it('leaves a toast to resume it when it is closed before the end, without storing the skip', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
    expect(await screen.findByText(TOAST)).toBeInTheDocument();
    expect(operationNames(relayEnv)).not.toContain('ConfigPresetResumeToastSkipMutation');
  });

  it('opens again on Resume set up, and leaves the toast again when closed again', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    await user.click(await screen.findByRole('button', { name: 'Resume set up' }));
    expect(screen.getByText('Quick Start - Platform Setup')).toBeInTheDocument();
    expect(screen.queryByText(TOAST)).not.toBeInTheDocument();
    expect(operationNames(relayEnv)).not.toContain('ConfigPresetResumeToastSkipMutation');
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    expect(await screen.findByText(TOAST)).toBeInTheDocument();
  });

  it('stores the skip with the X of the toast, and shows nothing more', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    await screen.findByText(TOAST);
    await user.click(screen.getByRole('button', { name: 'Close' }));
    await act(async () => {
      expect(relayEnv.mock.getMostRecentOperation().request.variables).toEqual({ input: { key: 'bootstrap_wizard_skipped', value: [true] } });
    });
    expect(operationNames(relayEnv)).toContain('ConfigPresetResumeToastSkipMutation');
    expect(screen.queryByText(TOAST)).not.toBeInTheDocument();
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
  });

  it('leaves the toast up on an Escape pressed elsewhere on the page, without storing the skip nor taking the key from the page', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    await screen.findByText(TOAST);
    // The graph and some dialogs ignore an Escape someone already handled
    const escapes: boolean[] = [];
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') escapes.push(event.defaultPrevented);
    };
    document.addEventListener('keydown', onKeyDown);
    try {
      act(() => document.body.focus());
      await user.keyboard('{Escape}');
    } finally {
      document.removeEventListener('keydown', onKeyDown);
    }
    expect(escapes).toEqual([false]);
    expect(screen.getByText(TOAST)).toBeInTheDocument();
    expect(operationNames(relayEnv)).not.toContain('ConfigPresetResumeToastSkipMutation');
  });

  it('leaves the toast up on a click between its buttons, without storing the skip', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the wizard' }));
    await screen.findByText(TOAST);
    await user.click(screen.getByTestId('config-preset-resume-toast-actions'));
    expect(screen.getByText(TOAST)).toBeInTheDocument();
    expect(operationNames(relayEnv)).not.toContain('ConfigPresetResumeToastSkipMutation');
  });

  it('leaves nothing once a finished import is closed', async () => {
    const { user, relayEnv } = renderWizard();
    await user.click(screen.getByRole('button', { name: 'Close the finished import' }));
    expect(screen.queryByText('Quick Start - Platform Setup')).not.toBeInTheDocument();
    expect(screen.queryByText(TOAST)).not.toBeInTheDocument();
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
  });
});
