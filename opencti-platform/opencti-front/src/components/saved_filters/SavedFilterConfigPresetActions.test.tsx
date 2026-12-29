import React from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../utils/tests/test-render';
import { isSavedFilterSharedOutsideUsers, SavedFilterExportButton, SavedFilterImportButton, useSavedFilterConfigPresetAccess } from './SavedFilterConfigPresetActions';

const mocks = vi.hoisted(() => ({
  canExport: false,
  canImport: false,
  presetV2: true,
  commit: vi.fn(),
}));

vi.mock('../i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
}));

vi.mock('../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (flag: string) => flag === 'CONFIG_PRESET_V2' && mocks.presetV2 }),
}));

vi.mock('../../private/components/settings/config_preset/export/useConfigPresetExportAccess', () => ({ default: () => mocks.canExport }));
vi.mock('../../private/components/settings/config_preset/import/partial/useConfigPresetPartialImportAccess', () => ({ default: () => mocks.canImport }));

vi.mock('../../private/components/settings/config_preset/import/partial/ConfigPresetPartialImportDialog', () => ({
  default: ({ open, type, scope, onBundleImported }: { open: boolean; type: string; scope?: string; onBundleImported: () => void }) => (open
    ? (
        <div role="dialog" aria-label={`import ${type}`} data-scope={scope}>
          <button type="button" onClick={onBundleImported}>Bundle imported</button>
        </div>
      )
    : null),
}));

describe('SavedFilterConfigPresetActions, the export and import of saved filters from their menu', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = false;
    mocks.canImport = false;
    mocks.presetV2 = true;
  });

  it('gives the access only with the configuration preset access and CONFIG_PRESET_V2 on', () => {
    expect(renderHook(() => useSavedFilterConfigPresetAccess()).result.current).toEqual({ canExport: false, canImport: false });
    mocks.canExport = true;
    mocks.canImport = true;
    expect(renderHook(() => useSavedFilterConfigPresetAccess()).result.current).toEqual({ canExport: true, canImport: true });
    mocks.presetV2 = false;
    expect(renderHook(() => useSavedFilterConfigPresetAccess()).result.current).toEqual({ canExport: false, canImport: false });
  });

  it('treats a saved filter shared with a group, an organization or everyone as exportable, not a private one', () => {
    expect(isSavedFilterSharedOutsideUsers([{ entity_type: 'User' }])).toBe(false);
    expect(isSavedFilterSharedOutsideUsers([{ entity_type: 'User' }, { entity_type: 'Group' }])).toBe(true);
    expect(isSavedFilterSharedOutsideUsers([{ entity_type: 'Organization' }])).toBe(true);
  });

  it('exports the saved filter as the only item of a bundle', () => {
    testRender(<SavedFilterExportButton standardId="saved-filter--1" isExportable />);
    fireEvent.click(screen.getByRole('button', { name: 'Export this saved filter' }));
    expect(mocks.commit).toHaveBeenCalledWith(expect.objectContaining({
      variables: { selections: [{ type: 'savedFilters', items: ['saved-filter--1'] }] },
    }));
  });

  it('disables the export of a saved filter that is not shared, says why, and does not select its row', async () => {
    const onRowClick = vi.fn();
    const { user } = testRender(<div role="presentation" onClick={onRowClick}><SavedFilterExportButton standardId="saved-filter--1" isExportable={false} /></div>);
    const button = screen.getByRole('button', { name: 'Export this saved filter' });
    expect(button).toBeDisabled();
    fireEvent.click(button.parentElement as HTMLElement);
    expect(onRowClick).not.toHaveBeenCalled();
    expect(mocks.commit).not.toHaveBeenCalled();
    await user.hover(button.parentElement as HTMLElement);
    expect((await screen.findAllByText('Only the saved filters shared with a group, an organization or the whole platform can be exported')).length).toBeGreaterThan(0);
  });

  it('imports from a bundle scoped to the list, and reads the saved filters again once imported', async () => {
    const onImported = vi.fn();
    testRender(<SavedFilterImportButton scope="view-indicators" onImported={onImported} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Import saved filters' }));
    expect(await screen.findByRole('dialog', { name: 'import savedFilters' })).toHaveAttribute('data-scope', 'view-indicators');
    fireEvent.click(screen.getByRole('button', { name: 'Bundle imported' }));
    expect(onImported).toHaveBeenCalledTimes(1);
  });
});
