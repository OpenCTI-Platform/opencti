import React, { useRef } from 'react';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import DialogActions from '@mui/material/DialogActions';
import { type AuthorizedMembersFieldValue } from '@components/common/form/AuthorizedMembersField';
import { Input } from '@filigran/design-system';
import { Form, Formik } from 'formik';
import { useFormatter } from '../../i18n';
import useAuth from '../../../utils/hooks/useAuth';
import useGranted, { KNOWLEDGE_KNSHAREDATATABLEVIEWS } from '../../../utils/hooks/useGranted';
import Security from '../../../utils/Security';
import { type AuthorizedMembers, authorizedMembersToInput, authorizedMembersToOptions } from '../../../utils/authorizedMembers';
import SavedFilterSharingSection from '../../saved_filters/SavedFilterSharingSection';
import type { MemberAccessInput } from './__generated__/useDataTableViewActionsAddMutation.graphql';

type DialogView = {
  name: string;
  creator_id?: string | null;
  authorizedMembers?: AuthorizedMembers;
};

export type DataTableViewDialogValues = {
  name: string;
  /** The members to share the view with: only given when the user can share views and changed them. */
  authorizedMembers?: MemberAccessInput[];
};

type DataTableViewDialogProps = {
  /** The view to edit; without it, the dialog saves a new view. */
  view?: DialogView;
  isSaving: boolean;
  onClose: () => void;
  onSubmit: (values: DataTableViewDialogValues) => void;
};

interface DataTableViewFormValues {
  name: string;
  authorized_members: AuthorizedMembersFieldValue;
}

/**
 * Name and sharing of a view, to save the columns of the panel as a new view or to edit an existing one.
 * As for the saved filters, the sharing is only offered to the users who can share views.
 */
const DataTableViewDialog = ({ view, isSaving, onClose, onSubmit }: DataTableViewDialogProps) => {
  const { t_i18n } = useFormatter();
  const { me } = useAuth();
  const canShare = useGranted([KNOWLEDGE_KNSHAREDATATABLEVIEWS]);
  const nameInputRef = useRef<HTMLInputElement | null>(null);
  const isEdit = !!view;

  const ownerMember = view?.authorizedMembers?.find((member) => member.member_id === view.creator_id);
  const owner = ownerMember
    ? { id: ownerMember.member_id ?? ownerMember.id, name: ownerMember.name, entity_type: ownerMember.entity_type }
    : { id: me.id, name: me.name, entity_type: 'User' };

  const initialValues: DataTableViewFormValues = {
    name: view?.name ?? '',
    authorized_members: view ? authorizedMembersToOptions(view.authorizedMembers ?? null) : null,
  };

  const handleSubmit = (values: DataTableViewFormValues) => {
    const members = canShare && values.authorized_members ? authorizedMembersToInput(values.authorized_members) : undefined;
    const initialMembers = authorizedMembersToInput(initialValues.authorized_members);
    // Editing: the members are only sent when they changed.
    const changed = !isEdit || JSON.stringify(members) !== JSON.stringify(initialMembers);
    onSubmit({
      name: values.name.trim(),
      authorizedMembers: members && changed ? members : undefined,
    });
  };

  return (
    <Dialog
      open
      onClose={onClose}
      size="medium"
      title={isEdit ? t_i18n('Edit view') : t_i18n('Save as new view')}
      slotProps={{
        // The transition mounts asynchronously: wait for it to fully enter before focusing.
        transition: { onEntered: () => nameInputRef.current?.focus() },
      }}
    >
      <Formik<DataTableViewFormValues> initialValues={initialValues} onSubmit={handleSubmit}>
        {({ values, setFieldValue }) => {
          const canSubmit = values.name.trim().length >= 2 && !isSaving;
          return (
            <Form>
              <Input
                ref={nameInputRef}
                label={t_i18n('Name')}
                placeholder={t_i18n('My view')}
                value={values.name}
                onChange={(event) => setFieldValue('name', event.target.value)}
              />
              <Security needs={[KNOWLEDGE_KNSHAREDATATABLEVIEWS]}>
                <SavedFilterSharingSection owner={owner} isEditMode={isEdit} />
              </Security>
              <DialogActions>
                <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
                <Button type="submit" disabled={!canSubmit}>{t_i18n('Save')}</Button>
              </DialogActions>
            </Form>
          );
        }}
      </Formik>
    </Dialog>
  );
};

export default DataTableViewDialog;
