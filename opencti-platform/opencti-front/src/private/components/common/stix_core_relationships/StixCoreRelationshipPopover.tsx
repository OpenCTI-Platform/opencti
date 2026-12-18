import React, { useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { Icon, IconButton, Menu, MenuContent, MenuItem, MenuTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import DeleteDialog from '../../../../components/DeleteDialog';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useDeletion from '../../../../utils/hooks/useDeletion';
import { deleteNodeFromContainer } from '../../../../utils/store';
import { KnowledgeBarRefreshEvent } from '../bulk/useForceUpdate';
import StixCoreRelationshipEdition from './StixCoreRelationshipEdition';
import { StixCoreRelationshipPopoverDeletionMutation } from './__generated__/StixCoreRelationshipPopoverDeletionMutation.graphql';

const stixCoreRelationshipPopoverDeletionMutation = graphql`
  mutation StixCoreRelationshipPopoverDeletionMutation($id: ID!) {
    stixCoreRelationshipEdit(id: $id) {
      delete
    }
  }
`;

interface StixCoreRelationshipPopoverProps {
  stixCoreRelationshipId: string;
  disabled?: boolean;
  // The list the relationship is removed from once deleted, unless onDelete is given
  paginationOptions?: unknown;
  connectionKey?: string;
  // The record holding that list; the root of the store when absent
  objectId?: string;
  // Called once deleted, in place of removing the relationship from the list
  onDelete?: () => void;
  isCoverage?: boolean;
}

// The "⋮" menu of a relationship line: update or delete the relationship
const StixCoreRelationshipPopover = ({
  stixCoreRelationshipId,
  disabled,
  paginationOptions,
  connectionKey = 'Pagination_stixCoreRelationships',
  objectId,
  onDelete,
  isCoverage,
}: StixCoreRelationshipPopoverProps) => {
  const { t_i18n } = useFormatter();
  const [displayUpdate, setDisplayUpdate] = useState(false);
  // The edition drawer or the deletion dialog takes the focus as the menu closes: the menu must not hand it back to its button
  const openingFromMenu = useRef(false);
  const deletion = useDeletion({});
  const { setDeleting, handleOpenDelete, handleCloseDelete } = deletion;
  const [commitDelete] = useApiMutation<StixCoreRelationshipPopoverDeletionMutation>(stixCoreRelationshipPopoverDeletionMutation);

  const submitDelete = () => {
    setDeleting(true);
    commitDelete({
      variables: { id: stixCoreRelationshipId },
      updater: (store) => {
        if (!onDelete) {
          deleteNodeFromContainer(store, objectId, connectionKey, paginationOptions, stixCoreRelationshipId);
        }
      },
      onCompleted: () => {
        setDeleting(false);
        handleCloseDelete();
        onDelete?.();
        // Update the knowledge bar counters
        dispatchEvent(new CustomEvent(KnowledgeBarRefreshEvent));
      },
      onError: () => {
        setDeleting(false);
      },
    });
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center' }}>
      <Menu modal={false}>
        <MenuTrigger asChild>
          <IconButton
            priority="tertiary"
            aria-label={t_i18n('Open menu')}
            icon={<Icon name="ellipsis-vertical" size={16} />}
            disabled={disabled}
            // The button sits inside a DataTable row, which is a link
            onClick={(event: React.MouseEvent) => {
              event.preventDefault();
              event.stopPropagation();
            }}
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
              setDisplayUpdate(true);
            }}
          >
            {t_i18n('Update')}
          </MenuItem>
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
      <StixCoreRelationshipEdition
        stixCoreRelationshipId={stixCoreRelationshipId}
        open={displayUpdate}
        handleClose={() => setDisplayUpdate(false)}
        noStoreUpdate={true}
        isCoverage={isCoverage}
      />
      <DeleteDialog
        deletion={deletion}
        submitDelete={submitDelete}
        message={t_i18n('Do you want to delete this relation?')}
      />
    </div>
  );
};

export default StixCoreRelationshipPopover;
