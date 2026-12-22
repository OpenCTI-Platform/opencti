import React, { useRef, useState } from 'react';
import { Icon, IconButton, Menu, MenuContent, MenuItem, MenuTrigger } from '@filigran/design-system';
import { graphql, useQueryLoader } from 'react-relay';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../../components/i18n';
import { deleteNode } from '../../../../utils/store';
import { NotifierLine_node$data } from './__generated__/NotifierLine_node.graphql';
import { NotifiersLinesPaginationQuery$variables } from './__generated__/NotifiersLinesPaginationQuery.graphql';
import NotifierEdition, { notifierEditionQuery } from './NotifierEdition';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import { NotifierEditionQuery } from './__generated__/NotifierEditionQuery.graphql';
import DeleteDialog from '../../../../components/DeleteDialog';
import useDeletion from '../../../../utils/hooks/useDeletion';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { useNotifierConfigPresetAccess, useNotifierExport } from './NotifierConfigPresetActions';

export const notifierPopoverDeletionMutation = graphql`
  mutation NotifierPopoverDeletionMutation($id: ID!) {
    notifierDelete(id: $id)
  }
`;

const NotifierPopover = ({ data, paginationOptions }: { data: NotifierLine_node$data; paginationOptions?: NotifiersLinesPaginationQuery$variables }) => {
  const { t_i18n } = useFormatter();
  const [queryRef, loadQuery] = useQueryLoader<NotifierEditionQuery>(notifierEditionQuery);
  // The menu must not take the focus back from the drawer or the dialog it opens
  const openingFromMenu = useRef(false);
  const [displayEdit, setDisplayEdit] = useState<boolean>(false);
  const [commit] = useApiMutation(notifierPopoverDeletionMutation);
  const { canExport } = useNotifierConfigPresetAccess();
  const { exportNotifier, exporting } = useNotifierExport();
  // delete
  const deletion = useDeletion({});
  const { setDeleting, handleCloseDelete, handleOpenDelete } = deletion;
  const submitDelete = () => {
    commit({
      variables: {
        id: data.id,
      },
      updater: (store) => {
        deleteNode(store, 'Pagination_notifiers', paginationOptions, data.id);
      },
      onCompleted: () => {
        setDeleting(false);
        handleCloseDelete();
      },
    });
  };
  // edition
  const handleDisplayEdit = () => {
    loadQuery({ id: data.id }, { fetchPolicy: 'store-and-network' });
    setDisplayEdit(true);
  };
  // Loader
  return (
    <>
      <Menu modal={false}>
        <MenuTrigger asChild>
          <IconButton
            priority="tertiary"
            aria-label={t_i18n('Open menu')}
            icon={<Icon name="ellipsis-vertical" size={16} />}
          />
        </MenuTrigger>
        <MenuContent
          align="end"
          onCloseAutoFocus={(event: Event) => {
            if (!openingFromMenu.current) return;
            openingFromMenu.current = false;
            event.preventDefault();
          }}
        >
          <MenuItem
            onSelect={() => {
              openingFromMenu.current = true;
              handleDisplayEdit();
            }}
          >
            {t_i18n('Update')}
          </MenuItem>
          {canExport && <MenuItem onSelect={() => exportNotifier(data.standard_id)} disabled={exporting}>{t_i18n('Export')}</MenuItem>}
          <MenuItem
            onSelect={() => {
              openingFromMenu.current = true;
              handleOpenDelete();
            }}
          >
            {t_i18n('Delete')}
          </MenuItem>
        </MenuContent>
      </Menu>
      <DeleteDialog
        deletion={deletion}
        submitDelete={submitDelete}
        message={t_i18n('Do you want to delete this notifier?')}
      />
      <Drawer
        title={t_i18n('Notifier edition')}
        open={displayEdit}
        onClose={() => setDisplayEdit(false)}
      >
        {queryRef && (
          <React.Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
            <NotifierEdition queryRef={queryRef} onClose={() => setDisplayEdit(false)} />
          </React.Suspense>
        )}
      </Drawer>
    </>
  );
};

export default NotifierPopover;
