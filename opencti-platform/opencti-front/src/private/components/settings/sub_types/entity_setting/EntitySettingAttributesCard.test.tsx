import React from 'react';
import { screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import EntitySettingAttributesCard from './EntitySettingAttributesCard';

const mocks = vi.hoisted(() => ({
  canExport: false,
  canImport: false,
  presetV2: true,
  commit: vi.fn(),
  fetchQuery: vi.fn(),
  refetch: { fails: false, data: undefined as unknown },
  handleError: vi.fn(),
  notifySuccess: vi.fn(),
  download: vi.fn(),
}));

vi.mock('js-file-download', () => ({ default: (...args: unknown[]) => mocks.download(...args) }));

vi.mock('../../../../../components/i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../components/i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (...args: unknown[]) => {
    mocks.fetchQuery(...args);
    return { toPromise: () => (mocks.refetch.fails ? Promise.reject(new Error('read failed')) : Promise.resolve(mocks.refetch.data)) };
  },
  handleError: (...args: unknown[]) => mocks.handleError(...args),
  MESSAGING$: { notifySuccess: (...args: unknown[]) => mocks.notifySuccess(...args) },
}));

vi.mock('../SubTypeOutletContext', () => ({
  useSubTypeOutletContext: () => ({ subType: { id: 'Report', settings: {} } }),
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
}));

vi.mock('./EntitySettingAttributes', () => ({ default: () => null }));
vi.mock('../../../../../components/SearchInput', () => ({ default: () => null }));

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

describe('EntitySettingAttributesCard, the export and import of the attribute settings', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = false;
    mocks.canImport = false;
    mocks.presetV2 = true;
    mocks.refetch.fails = false;
    mocks.refetch.data = undefined;
  });

  it('offers neither the export nor the import without the configuration preset', () => {
    testRender(<EntitySettingAttributesCard />);
    expect(screen.queryByRole('button', { name: 'Export the attribute settings' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import attribute settings' })).not.toBeInTheDocument();
  });

  it('offers neither the export nor the import without CONFIG_PRESET_V2', () => {
    mocks.canExport = true;
    mocks.canImport = true;
    mocks.presetV2 = false;
    testRender(<EntitySettingAttributesCard />);
    expect(screen.queryByRole('button', { name: 'Export the attribute settings' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import attribute settings' })).not.toBeInTheDocument();
  });

  it('exports the attribute settings of the entity type as one JSON file', async () => {
    mocks.canExport = true;
    mocks.refetch.data = { entitySettingByType: { attributesConfigurationExport: '{"id":"Report"}' } };
    const { user } = testRender(<EntitySettingAttributesCard />);
    await user.click(screen.getByRole('button', { name: 'Export the attribute settings' }));
    expect(mocks.fetchQuery).toHaveBeenCalledWith(expect.anything(), { targetType: 'Report' }, { fetchPolicy: 'network-only' });
    await vi.waitFor(() => expect(mocks.download).toHaveBeenCalledWith(expect.any(Blob), 'Report-attributes.json'));
  });

  it('tells the user when the export fails', async () => {
    mocks.canExport = true;
    mocks.refetch.fails = true;
    const { user } = testRender(<EntitySettingAttributesCard />);
    await user.click(screen.getByRole('button', { name: 'Export the attribute settings' }));
    await vi.waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(expect.any(Error)));
    expect(mocks.download).not.toHaveBeenCalled();
  });

  it('imports one JSON file of the entity type and tells the outcome', async () => {
    mocks.canImport = true;
    const { user, container } = testRender(<EntitySettingAttributesCard />);
    await user.click(screen.getByRole('button', { name: 'Import attribute settings' }));
    expect(screen.getByRole('dialog', { name: 'import attributes' })).toHaveAttribute('data-file', 'yes');
    const file = new File(['{}'], 'Report-attributes.json', { type: 'application/json' });
    await user.upload(container.querySelector('input[type="file"]') as HTMLInputElement, file);
    expect(mocks.commit).toHaveBeenCalledWith(expect.objectContaining({ variables: { targetType: 'Report', file } }));
    const { onCompleted } = mocks.commit.mock.calls[0][0];
    onCompleted({ entitySettingAttributesConfigurationImport: { status: 'overwritten', reason: 'Unknown attributes left out: foo' } });
    expect(mocks.notifySuccess).toHaveBeenCalledWith('Attribute settings imported. Unknown attributes left out: foo');
    onCompleted({ entitySettingAttributesConfigurationImport: { status: 'unchanged', reason: null } });
    expect(mocks.notifySuccess).toHaveBeenLastCalledWith('Attribute settings already up to date');
  });

  it('imports from a bundle scoped to the entity type, and reads the settings again after the import', async () => {
    mocks.canImport = true;
    const { user } = testRender(<EntitySettingAttributesCard />);
    await user.click(screen.getByRole('button', { name: 'Import attribute settings' }));
    const dialog = screen.getByRole('dialog', { name: 'import attributes' });
    expect(dialog).toHaveAttribute('data-scope', 'Report');
    await user.click(screen.getByRole('button', { name: 'Bundle imported' }));
    expect(mocks.fetchQuery).toHaveBeenCalledWith(expect.anything(), { targetType: 'Report' }, { fetchPolicy: 'network-only' });
  });

  it('tells the user when the read of the settings after the import fails', async () => {
    mocks.canImport = true;
    mocks.refetch.fails = true;
    const { user } = testRender(<EntitySettingAttributesCard />);
    await user.click(screen.getByRole('button', { name: 'Import attribute settings' }));
    await user.click(screen.getByRole('button', { name: 'Bundle imported' }));
    await vi.waitFor(() => expect(mocks.handleError).toHaveBeenCalledWith(expect.any(Error)));
  });
});
