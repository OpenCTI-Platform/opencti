import React from 'react';
import { screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import EntitySettingCustomOverview from './EntitySettingCustomOverview';

const mocks = vi.hoisted(() => ({
  canExport: false,
  canImport: false,
  presetV2: true,
  commit: vi.fn(),
  fetchQuery: vi.fn(),
  // What the read of the layout after an import resolves to, or rejects with
  refetch: { fails: false },
  handleError: vi.fn(),
}));

vi.mock('../../../../../components/i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../components/i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  useFragment: () => ({ id: 'setting-id', overview_layout_customization: [{ key: 'details', width: 6, label: 'Entity details' }] }),
}));

vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (...args: unknown[]) => {
    mocks.fetchQuery(...args);
    return { toPromise: () => (mocks.refetch.fails ? Promise.reject(new Error('read failed')) : Promise.resolve()) };
  },
  handleError: (...args: unknown[]) => mocks.handleError(...args),
}));

vi.mock('../SubTypeOutletContext', () => ({
  useSubTypeOutletContext: () => ({ subType: { id: 'Report', settings: {} } }),
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
}));

vi.mock('./EntitySettingsOverviewLayoutCustomization', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./EntitySettingsOverviewLayoutCustomization')>()),
  default: () => null,
}));

vi.mock('../../../../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (flag: string) => flag === 'CONFIG_PRESET_V2' && mocks.presetV2 }),
}));

vi.mock('../../config_preset/export/useConfigPresetExportAccess', () => ({ default: () => mocks.canExport }));
vi.mock('../../config_preset/import/partial/useConfigPresetPartialImportAccess', () => ({ default: () => mocks.canImport }));

vi.mock('../../config_preset/import/partial/ConfigPresetPartialImportDialog', () => ({
  default: ({ open, type, scope, onChooseFile, onBundleImported }: {
    open: boolean;
    type: string;
    scope?: string;
    onChooseFile?: () => void;
    onBundleImported: () => void;
  }) => (open
    ? (
        <div role="dialog" aria-label={`import ${type}`} data-scope={scope} data-file={onChooseFile ? 'yes' : 'no'}>
          <button type="button" onClick={onBundleImported}>Bundle imported</button>
        </div>
      )
    : null),
}));

describe('EntitySettingCustomOverview, the export and import of the layout', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = false;
    mocks.canImport = false;
    mocks.presetV2 = true;
    mocks.refetch.fails = false;
  });

  it('offers neither the export nor the import without the configuration preset', () => {
    testRender(<EntitySettingCustomOverview />);
    expect(screen.queryByRole('button', { name: 'Export the overview layout' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import an overview layout' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reset to default layout' })).toBeInTheDocument();
  });

  it('offers neither the export nor the import without CONFIG_PRESET_V2', () => {
    mocks.canExport = true;
    mocks.canImport = true;
    mocks.presetV2 = false;
    testRender(<EntitySettingCustomOverview />);
    expect(screen.queryByRole('button', { name: 'Export the overview layout' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import an overview layout' })).not.toBeInTheDocument();
  });

  it('exports the layout of the entity type as a configuration bundle', async () => {
    mocks.canExport = true;
    const { user } = testRender(<EntitySettingCustomOverview />);
    await user.click(screen.getByRole('button', { name: 'Export the overview layout' }));
    expect(mocks.commit).toHaveBeenCalledWith(expect.objectContaining({
      variables: { selections: [{ type: 'overviewLayouts', items: ['Report'] }] },
    }));
  });

  it('imports from a bundle only, scoped to the entity type, and reads the layout again after the import', async () => {
    mocks.canImport = true;
    const { user } = testRender(<EntitySettingCustomOverview />);
    await user.click(screen.getByRole('button', { name: 'Import an overview layout' }));
    const dialog = screen.getByRole('dialog', { name: 'import overviewLayouts' });
    expect(dialog).toHaveAttribute('data-scope', 'Report');
    expect(dialog).toHaveAttribute('data-file', 'no');
    await user.click(screen.getByRole('button', { name: 'Bundle imported' }));
    expect(mocks.fetchQuery).toHaveBeenCalledWith(expect.anything(), { targetType: 'Report' }, { fetchPolicy: 'network-only' });
  });

  it('tells the user when the read of the layout after the import fails', async () => {
    mocks.canImport = true;
    mocks.refetch.fails = true;
    const { user } = testRender(<EntitySettingCustomOverview />);
    await user.click(screen.getByRole('button', { name: 'Import an overview layout' }));
    await user.click(screen.getByRole('button', { name: 'Bundle imported' }));
    await vi.waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(expect.any(Error)));
  });
});
