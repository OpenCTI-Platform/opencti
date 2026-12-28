import React from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import WorkflowConfigPresetActions, { WorkflowConfigPresetImportDialog } from './WorkflowConfigPresetActions';

const mocks = vi.hoisted(() => ({
  canExport: false,
  canImport: false,
  presetV2: true,
  commit: vi.fn(),
}));

vi.mock('../../../../../components/i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../components/i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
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

const renderActions = (props: Partial<React.ComponentProps<typeof WorkflowConfigPresetActions>> = {}) => {
  const onImport = vi.fn();
  testRender(<WorkflowConfigPresetActions entityType="Case-Rfi" scope="GLOBAL" hasPublishedVersion onImport={onImport} {...props} />);
  return { onImport };
};

describe('WorkflowConfigPresetActions, the export and import of the workflow of an entity type', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = false;
    mocks.canImport = false;
    mocks.presetV2 = true;
  });

  it('offers neither the export nor the import without the configuration preset access', () => {
    renderActions();
    expect(screen.queryByRole('button', { name: 'Export' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import' })).not.toBeInTheDocument();
  });

  it('offers neither of them while CONFIG_PRESET_V2 is off, even to a user with the access', () => {
    mocks.canExport = true;
    mocks.canImport = true;
    mocks.presetV2 = false;
    renderActions();
    expect(screen.queryByRole('button', { name: 'Export' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import' })).not.toBeInTheDocument();
  });

  it('exports the workflow of the scope as the only item of a bundle', () => {
    mocks.canExport = true;
    renderActions({ scope: 'REQUEST_ACCESS' });
    fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(mocks.commit).toHaveBeenCalledWith(expect.objectContaining({
      variables: { selections: [{ type: 'workflows', items: ['Case-Rfi.request_access'] }] },
    }));
  });

  it('cannot export a workflow that was never published', () => {
    mocks.canExport = true;
    renderActions({ hasPublishedVersion: false });
    expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled();
  });

  it('asks to open the import dialog, which it does not hold', () => {
    mocks.canImport = true;
    const { onImport } = renderActions();
    fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    expect(onImport).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('imports from a bundle only, scoped to the entity type, and reads the workflow again once imported', () => {
    mocks.canImport = true;
    const onImported = vi.fn();
    testRender(<WorkflowConfigPresetImportDialog open entityType="Case-Rfi" onClose={vi.fn()} onImported={onImported} />);
    const dialog = screen.getByRole('dialog', { name: 'import workflows' });
    expect(dialog).toHaveAttribute('data-scope', 'Case-Rfi');
    expect(dialog).toHaveAttribute('data-file', 'no');
    fireEvent.click(screen.getByRole('button', { name: 'Bundle imported' }));
    expect(onImported).toHaveBeenCalledTimes(1);
  });

  it('has no import dialog without the access or while CONFIG_PRESET_V2 is off', () => {
    mocks.canImport = true;
    mocks.presetV2 = false;
    testRender(<WorkflowConfigPresetImportDialog open entityType="Case-Rfi" onClose={vi.fn()} onImported={vi.fn()} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
