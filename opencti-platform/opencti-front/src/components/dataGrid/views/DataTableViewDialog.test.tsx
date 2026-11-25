import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { useFormikContext } from 'formik';
import DataTableViewDialog from './DataTableViewDialog';
import useAuth from '../../../utils/hooks/useAuth';
import useGranted from '../../../utils/hooks/useGranted';
import testRender from '../../../utils/tests/test-render';

vi.mock('../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));
vi.mock('../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/hooks/useGranted')>()),
  default: vi.fn(),
}));
vi.mock('../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));
// The sharing section searches the members of the platform: here it only lets the test choose who the view is shared with.
vi.mock('../../saved_filters/SavedFilterSharingSection', () => ({
  default: () => {
    const { setFieldValue } = useFormikContext();
    return (
      <button
        type="button"
        onClick={() => setFieldValue('authorized_members', [{ label: 'Everybody', type: 'Group', value: 'ALL', accessRight: 'view' }])}
      >
        share with everybody
      </button>
    );
  },
}));

const view = {
  name: 'Team view',
  creator_id: 'me',
  authorizedMembers: [{ id: 'm1', name: 'Me', entity_type: 'User', access_right: 'admin', member_id: 'me', groups_restriction: [] }],
};

describe('DataTableViewDialog', () => {
  const onSubmit = vi.fn();
  const onClose = vi.fn();

  const renderDialog = (props: Partial<React.ComponentProps<typeof DataTableViewDialog>> = {}) => testRender(
    <DataTableViewDialog isSaving={false} onClose={onClose} onSubmit={onSubmit} {...props} />,
  );
  const saveButton = () => screen.getByRole('button', { name: 'Save' });
  const typeName = (name: string) => fireEvent.change(screen.getByLabelText('Name'), { target: { value: name } });

  beforeEach(() => {
    vi.clearAllMocks();
    (useAuth as Mock).mockReturnValue({ me: { id: 'me', name: 'Me' } });
    (useGranted as Mock).mockReturnValue(false);
  });

  describe('new view', () => {
    it('can only be saved with a name of at least 2 characters, trimmed', async () => {
      renderDialog();
      expect(screen.getByText('Save as new view')).toBeInTheDocument();
      expect(saveButton()).toBeDisabled();
      typeName(' a ');
      expect(saveButton()).toBeDisabled();
      typeName('  Weekly review ');
      expect(saveButton()).toBeEnabled();
      fireEvent.click(saveButton());
      await waitFor(() => expect(onSubmit).toHaveBeenCalledWith({ name: 'Weekly review', authorizedMembers: undefined }));
    });

    it('cannot be saved while it is being saved', () => {
      renderDialog({ isSaving: true });
      typeName('Weekly review');
      expect(saveButton()).toBeDisabled();
    });

    it('does not offer the sharing to a user who cannot share views', () => {
      renderDialog();
      expect(screen.queryByRole('button', { name: 'share with everybody' })).not.toBeInTheDocument();
    });

    it('shares the view with the members chosen by a user who can share views', async () => {
      (useGranted as Mock).mockReturnValue(true);
      renderDialog();
      typeName('Weekly review');
      fireEvent.click(screen.getByRole('button', { name: 'share with everybody' }));
      fireEvent.click(saveButton());
      await waitFor(() => expect(onSubmit).toHaveBeenCalledWith({
        name: 'Weekly review',
        authorizedMembers: [{ id: 'ALL', access_right: 'view', groups_restriction_ids: undefined }],
      }));
    });
  });

  describe('existing view', () => {
    it('shows the name of the view, and renames it', async () => {
      renderDialog({ view });
      expect(screen.getByText('Edit view')).toBeInTheDocument();
      expect(screen.getByLabelText('Name')).toHaveValue('Team view');
      typeName('Renamed view');
      fireEvent.click(saveButton());
      await waitFor(() => expect(onSubmit).toHaveBeenCalledWith({ name: 'Renamed view', authorizedMembers: undefined }));
    });

    it('does not send the members when they did not change, even for a user who can share views', async () => {
      (useGranted as Mock).mockReturnValue(true);
      renderDialog({ view });
      typeName('Renamed view');
      fireEvent.click(saveButton());
      await waitFor(() => expect(onSubmit).toHaveBeenCalledWith({ name: 'Renamed view', authorizedMembers: undefined }));
    });

    it('sends the members when they changed', async () => {
      (useGranted as Mock).mockReturnValue(true);
      renderDialog({ view });
      fireEvent.click(screen.getByRole('button', { name: 'share with everybody' }));
      fireEvent.click(saveButton());
      await waitFor(() => expect(onSubmit).toHaveBeenCalledWith({
        name: 'Team view',
        authorizedMembers: [{ id: 'ALL', access_right: 'view', groups_restriction_ids: undefined }],
      }));
    });

    it('does not offer the sharing to a user who cannot share views', () => {
      renderDialog({ view });
      expect(screen.queryByRole('button', { name: 'share with everybody' })).not.toBeInTheDocument();
    });
  });

  it('closes without saving', () => {
    renderDialog();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });
});
