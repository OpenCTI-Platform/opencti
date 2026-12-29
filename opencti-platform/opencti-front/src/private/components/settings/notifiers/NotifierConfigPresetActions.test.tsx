import React from 'react';
import { fireEvent, renderHook, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import { NotifierImportButton, useNotifierConfigPresetAccess, useNotifierExport } from './NotifierConfigPresetActions';

const mocks = vi.hoisted(() => ({
  canExport: false,
  canImport: false,
  presetV2: true,
  commit: vi.fn(),
}));

vi.mock('../../../../components/i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../components/i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
}));

vi.mock('../../../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (flag: string) => flag === 'CONFIG_PRESET_V2' && mocks.presetV2 }),
}));

vi.mock('../config_preset/export/useConfigPresetExportAccess', () => ({ default: () => mocks.canExport }));
vi.mock('../config_preset/import/partial/useConfigPresetPartialImportAccess', () => ({ default: () => mocks.canImport }));

vi.mock('../config_preset/import/partial/ConfigPresetPartialImportDialog', () => ({
  default: ({ open, type, onBundleImported }: { open: boolean; type: string; onBundleImported: () => void }) => (open
    ? (
        <div role="dialog" aria-label={`import ${type}`}>
          <button type="button" onClick={onBundleImported}>Bundle imported</button>
        </div>
      )
    : null),
}));

describe('NotifierConfigPresetActions, the export and import of notifiers', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = false;
    mocks.canImport = false;
    mocks.presetV2 = true;
  });

  it('gives the access only with the configuration preset access and CONFIG_PRESET_V2 on', () => {
    expect(renderHook(() => useNotifierConfigPresetAccess()).result.current).toEqual({ canExport: false, canImport: false });
    mocks.canExport = true;
    mocks.canImport = true;
    expect(renderHook(() => useNotifierConfigPresetAccess()).result.current).toEqual({ canExport: true, canImport: true });
    mocks.presetV2 = false;
    expect(renderHook(() => useNotifierConfigPresetAccess()).result.current).toEqual({ canExport: false, canImport: false });
  });

  it('exports the notifier as the only item of a bundle', () => {
    const { result } = renderHook(() => useNotifierExport());
    result.current.exportNotifier('notifier--1');
    expect(mocks.commit).toHaveBeenCalledWith(expect.objectContaining({
      variables: { selections: [{ type: 'notifiers', items: ['notifier--1'] }] },
    }));
  });

  it('opens the import of notifiers, and reads the list again once imported', async () => {
    const onImported = vi.fn();
    testRender(<NotifierImportButton onImported={onImported} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Import notifiers' }));
    expect(await screen.findByRole('dialog', { name: 'import notifiers' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Bundle imported' }));
    expect(onImported).toHaveBeenCalledTimes(1);
  });
});
