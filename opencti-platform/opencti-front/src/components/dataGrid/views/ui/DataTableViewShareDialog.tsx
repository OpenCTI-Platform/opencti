import React from 'react';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import DialogActions from '@mui/material/DialogActions';
import { type AuthorizedMembersFieldValue } from '@components/common/form/AuthorizedMembersField';
import { Form, Formik } from 'formik';
import { useFormatter } from '../../../i18n';
import useAuth from '../../../../utils/hooks/useAuth';
import { type AuthorizedMembers, authorizedMembersToInput, authorizedMembersToOptions } from '../../../../utils/authorizedMembers';
import SavedFilterSharingSection from '../../../saved_filters/SavedFilterSharingSection';
import type { MemberAccessInput } from '../api/__generated__/useDataTableViewMutationsAddMutation.graphql';

type SharedView = {
  name: string;
  creator_id?: string | null;
  authorizedMembers?: AuthorizedMembers;
};

type DataTableViewShareDialogProps = {
  view: SharedView;
  isSaving: boolean;
  onClose: () => void;
  onSubmit: (authorizedMembers: MemberAccessInput[]) => void;
};

interface ShareFormValues {
  authorized_members: AuthorizedMembersFieldValue;
}

/**
 * Who a view is shared with (users, groups and organizations, who can see it or manage it). A view is private until
 * it is shared. As for the saved filters, only the users who can share views open it.
 */
const DataTableViewShareDialog = ({ view, isSaving, onClose, onSubmit }: DataTableViewShareDialogProps) => {
  const { t_i18n } = useFormatter();
  const { me } = useAuth();

  const ownerMember = view.authorizedMembers?.find((member) => member.member_id === view.creator_id);
  const owner = ownerMember
    ? { id: ownerMember.member_id ?? ownerMember.id, name: ownerMember.name, entity_type: ownerMember.entity_type }
    : { id: me.id, name: me.name, entity_type: 'User' };
  const initialValues: ShareFormValues = { authorized_members: authorizedMembersToOptions(view.authorizedMembers ?? null) };

  return (
    <Dialog open onClose={onClose} size="medium" title={t_i18n('Share view')}>
      <Formik<ShareFormValues> initialValues={initialValues} onSubmit={(values) => onSubmit(authorizedMembersToInput(values.authorized_members))}>
        <Form>
          <SavedFilterSharingSection owner={owner} isEditMode defaultExpanded />
          <DialogActions>
            <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
            <Button type="submit" disabled={isSaving}>{t_i18n('Save')}</Button>
          </DialogActions>
        </Form>
      </Formik>
    </Dialog>
  );
};

export default DataTableViewShareDialog;
