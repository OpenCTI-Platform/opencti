import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import DialogActions from '@mui/material/DialogActions';
import { ChangeEvent, useRef, useState } from 'react';
import { Form, Formik } from 'formik';
import { graphql } from 'react-relay';
import { useDataTableContext } from 'src/components/dataGrid/components/DataTableContext';
import { useFormatter } from 'src/components/i18n';
import { type SavedFiltersSelectionData } from 'src/components/saved_filters/SavedFilterSelection';
import { SavedFilterCreateDialogMutation$data } from 'src/components/saved_filters/__generated__/SavedFilterCreateDialogMutation.graphql';
import { insertNode } from 'src/utils/store';
import useApiMutation from '../../utils/hooks/useApiMutation';
import useAuth from '../../utils/hooks/useAuth';
import { KNOWLEDGE_KNSHAREFILTERS } from '../../utils/hooks/useGranted';
import { authorizedMembersToInput } from '../../utils/authorizedMembers';
import { type AuthorizedMembersFieldValue } from '@components/common/form/AuthorizedMembersField';
import getSavedFilterScopeFilter from './getSavedFilterScopeFilter';
import SavedFilterSharingSection from './SavedFilterSharingSection';
import Security from '../../utils/Security';
import { Input } from '@filigran/design-system';
import { serializeSavedFilterGroup } from './savedFiltersUtils';

// Kept for backward compatibility: the helper now lives in savedFiltersUtils (pure, testable).
export { serializeSavedFilterGroup } from './savedFiltersUtils';

const savedFilterCreateDialogMutation = graphql`
  mutation SavedFilterCreateDialogMutation($input: SavedFilterAddInput!) {
    savedFilterAdd(input: $input) {
      id
      standard_id
      name
      filters
      scope
      creator_id
      currentUserAccessRight
      authorizedMembers {
        id
        name
        entity_type
        access_right
        member_id
        groups_restriction {
          id
          name
        }
      }
    }
  }
`;

type SavedFilterDialogProps = {
  onClose: () => void;
  isOpen: boolean;
  setCurrentSavedFilter: (savedFilter: SavedFiltersSelectionData | undefined) => void;
};

interface SavedFilterFormValues {
  authorized_members: AuthorizedMembersFieldValue;
}

const SavedFilterCreateDialog = ({ isOpen, onClose, setCurrentSavedFilter }: SavedFilterDialogProps) => {
  const { t_i18n } = useFormatter();
  const { me } = useAuth();
  const nameInputRef = useRef<HTMLInputElement | null>(null);

  const owner = { id: me.id, name: me.name, entity_type: 'User' };

  const {
    useDataTablePaginationLocalStorage: {
      localStorageKey,
      helpers,
      viewStorage: { filters },
    },
  } = useDataTableContext();

  const [filterName, setFilterName] = useState<string>();

  const [commit] = useApiMutation(
    savedFilterCreateDialogMutation,
    undefined,
    {
      successMessage: t_i18n('Saved filter successfully created'),
    },
  );

  const handleChange = (event: ChangeEvent<HTMLInputElement>) => {
    if (event.target.value === '') setFilterName(undefined);
    else setFilterName(event.target.value);
  };

  const handleSubmitSaveFilter = (values: SavedFilterFormValues) => {
    // No members given: undefined, so the backend applies its default access
    const restrictedMembers = values.authorized_members ? authorizedMembersToInput(values.authorized_members) : undefined;

    commit({
      variables: {
        input: {
          name: filterName,
          filters: serializeSavedFilterGroup(filters),
          scope: localStorageKey,
          authorized_members: restrictedMembers,
        },
      },
      updater: (store) => {
        const scopeFilter = getSavedFilterScopeFilter(localStorageKey);
        insertNode(store, 'SavedFilters_savedFilters', { filters: scopeFilter }, 'savedFilterAdd');
      },
      onCompleted: (response) => {
        const { savedFilterAdd } = response as SavedFilterCreateDialogMutation$data;
        if (!savedFilterAdd) return;
        setCurrentSavedFilter(savedFilterAdd);
        helpers.handleChangeSavedFilters(savedFilterAdd);
        onClose();
      },
      onError: () => {
        onClose();
      },
    });
  };

  return (
    <Dialog
      open={isOpen}
      onClose={onClose}
      size="medium"
      title={t_i18n('Save filter')}
      slotProps={{
        // MUI's transition mounts asynchronously; focusing on mount would
        // race the DOM insertion, so wait for it to fully enter instead
        // (same pattern as WorkflowTransitions.tsx's comment dialog).
        transition: { onEntered: () => nameInputRef.current?.focus() },
      }}
    >
      <Formik<SavedFilterFormValues>
        initialValues={{ authorized_members: null }}
        onSubmit={handleSubmitSaveFilter}
      >
        {({ submitForm }) => (
          <Form>
            <Input
              ref={nameInputRef}
              label={t_i18n('Name')}
              placeholder={t_i18n('My saved filter')}
              value={filterName}
              onChange={handleChange}
            />
            <Security needs={[KNOWLEDGE_KNSHAREFILTERS]}>
              <SavedFilterSharingSection
                owner={owner}
              />
            </Security>
            <DialogActions>
              <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
              <Button onClick={submitForm} disabled={!filterName}>{t_i18n('Save')}</Button>
            </DialogActions>
          </Form>
        )}
      </Formik>
    </Dialog>
  );
};

export default SavedFilterCreateDialog;
