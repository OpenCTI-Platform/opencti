import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../../utils/tests/test-render';
import ConfigPresetPartialImportDialog from './ConfigPresetPartialImportDialog';

vi.mock('../../../../../../components/i18n', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../../components/i18n')>()),
  useFormatter: () => ({ t_i18n: (value: string) => value }),
}));

vi.mock('./ConfigPresetPartialImport', () => ({
  default: ({ type, scope, onBack }: { type: string; scope?: string; onBack?: () => void }) => (
    <div data-testid="bundle-import" data-type={type} data-scope={scope} data-back={onBack ? 'yes' : 'no'} />
  ),
}));

const props = {
  open: true,
  onClose: vi.fn(),
  title: 'Import',
  type: 'overviewLayouts',
  scope: 'Report',
  itemsLabel: 'overview layouts',
  onBundleImported: vi.fn(),
};

describe('ConfigPresetPartialImportDialog', () => {
  it('starts with the choice of the method when the screen has a file import of its own', () => {
    testRender(<ConfigPresetPartialImportDialog {...props} onChooseFile={vi.fn()} fileLabel="File" fileDescription="A file" bundleDescription="A bundle" />);
    expect(screen.getByText('Method')).toBeInTheDocument();
    expect(screen.queryByTestId('bundle-import')).not.toBeInTheDocument();
  });

  it('starts with the bundle, without a way back, when the screen has no file import', () => {
    testRender(<ConfigPresetPartialImportDialog {...props} />);
    expect(screen.queryByText('Method')).not.toBeInTheDocument();
    expect(screen.getByText('Select file')).toBeInTheDocument();
    const bundleImport = screen.getByTestId('bundle-import');
    expect(bundleImport).toHaveAttribute('data-type', 'overviewLayouts');
    expect(bundleImport).toHaveAttribute('data-scope', 'Report');
    expect(bundleImport).toHaveAttribute('data-back', 'no');
  });
});
