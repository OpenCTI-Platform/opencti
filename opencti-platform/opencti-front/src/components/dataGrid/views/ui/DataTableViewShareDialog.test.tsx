import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { useFormikContext } from 'formik';
import DataTableViewShareDialog from './DataTableViewShareDialog';
import useAuth from '../../../../utils/hooks/useAuth';
import testRender from '../../../../utils/tests/test-render';

vi.mock('../../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));
vi.mock('../../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));
// The sharing section searches the members of the platform: here it only lets the test choose who the view is shared with.
vi.mock('../../../saved_filters/SavedFilterSharingSection', () => ({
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

describe('DataTableViewShareDialog', () => {
  const onSubmit = vi.fn();
  const onClose = vi.fn();
  const renderDialog = (props: Partial<React.ComponentProps<typeof DataTableViewShareDialog>> = {}) => testRender(
    <DataTableViewShareDialog view={view} isSaving={false} onClose={onClose} onSubmit={onSubmit} {...props} />,
  );

  beforeEach(() => {
    vi.clearAllMocks();
    (useAuth as Mock).mockReturnValue({ me: { id: 'me', name: 'Me' } });
  });

  it('shares the view with the members chosen', async () => {
    renderDialog();
    expect(screen.getByText('Share view')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'share with everybody' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledWith([{ id: 'ALL', access_right: 'view', groups_restriction_ids: undefined }]));
  });

  it('keeps the members of the view when nothing is changed', async () => {
    renderDialog();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledWith([expect.objectContaining({ id: 'me', access_right: 'admin' })]));
  });

  it('cannot be saved while it is being saved', () => {
    renderDialog({ isSaving: true });
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('closes without saving', () => {
    renderDialog();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalled();
    expect(onSubmit).not.toHaveBeenCalled();
  });
});
