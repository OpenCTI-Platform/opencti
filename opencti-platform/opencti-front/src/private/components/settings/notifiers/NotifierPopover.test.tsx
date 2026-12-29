import React from 'react';
import { screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import NotifierPopover from './NotifierPopover';
import { NotifierLine_node$data } from './__generated__/NotifierLine_node.graphql';

const mocks = vi.hoisted(() => ({ canExport: true, exportNotifier: vi.fn() }));

vi.mock('./NotifierConfigPresetActions', () => ({
  useNotifierConfigPresetAccess: () => ({ canExport: mocks.canExport, canImport: false }),
  useNotifierExport: () => ({ exportNotifier: mocks.exportNotifier, exporting: false }),
}));

const data = { id: 'notifier-id', standard_id: 'notifier--1', name: 'Slack' } as unknown as NotifierLine_node$data;

const openMenu = async () => {
  const { user } = testRender(<NotifierPopover data={data} />);
  await user.click(screen.getByRole('button', { name: 'Open menu' }));
  return user;
};

describe('NotifierPopover', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canExport = true;
  });

  it('exports the notifier by its standard id', async () => {
    const user = await openMenu();
    await user.click(await screen.findByRole('menuitem', { name: 'Export' }));
    expect(mocks.exportNotifier).toHaveBeenCalledWith('notifier--1');
  });

  it('does not offer the export without the access', async () => {
    mocks.canExport = false;
    await openMenu();
    expect(await screen.findByRole('menuitem', { name: 'Update' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Export' })).not.toBeInTheDocument();
  });

  it('asks for a confirmation before the deletion', async () => {
    const user = await openMenu();
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    expect(await screen.findByText('Do you want to delete this notifier?')).toBeInTheDocument();
  });
});
