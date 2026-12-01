import React, { useState } from 'react';
import { graphql } from 'react-relay';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import IconButton from '@common/button/IconButton';
import MoreVert from '@mui/icons-material/MoreVert';
import { useFormatter } from '../../../../components/i18n';
import { QueryRenderer } from '../../../../relay/environment';
import MarkingDefinitionEdition from './MarkingDefinitionEdition';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { deleteNode } from '../../../../utils/store';
import useSensitiveModifications from '../../../../utils/hooks/useSensitiveModifications';
import DeleteDialog from '../../../../components/DeleteDialog';
import useDeletion from '../../../../utils/hooks/useDeletion';

const markingDefinitionPopoverDeletionMutation = graphql`
  mutation MarkingDefinitionPopoverDeletionMutation($id: ID!) {
    markingDefinitionEdit(id: $id) {
      delete
    }
  }
`;

const markingDefinitionEditionQuery = graphql`
  query MarkingDefinitionPopoverEditionQuery($id: String!) {
    markingDefinition(id: $id) {
      editContext {
          name
          focusOn
      }
      ...MarkingDefinitionEdition_markingDefinition
    }
  }
`;

const MarkingDefinitionPopover = ({
  markingDefinition, paginationOptions,
}) => {
  const { t_i18n } = useFormatter();
  const { isSensitive, isAllowed } = useSensitiveModifications('markings', markingDefinition.standard_id);
  const [anchorEl, setAnchorEl] = useState(null);
  const [displayUpdate, setDisplayUpdate] = useState(false);
  // The edition (its query and subscription) is mounted while its drawer is shown, until its closing slide ends
  const [updateMounted, setUpdateMounted] = useState(false);
  const disabled = !isAllowed && isSensitive;

  const handleOpen = (event) => {
    setAnchorEl(event.currentTarget);
  };

  const handleClose = () => {
    setAnchorEl(null);
  };

  const handleOpenUpdate = () => {
    setDisplayUpdate(true);
    setUpdateMounted(true);
    handleClose();
  };

  const handleCloseUpdate = () => {
    setDisplayUpdate(false);
  };

  const handleExitedUpdate = () => {
    setUpdateMounted(false);
  };

  const [commit] = useApiMutation(markingDefinitionPopoverDeletionMutation);

  const deletion = useDeletion({ handleClose });
  const { setDeleting, handleOpenDelete, handleCloseDelete } = deletion;
  const submitDelete = () => {
    setDeleting(true);
    commit({
      variables: {
        id: markingDefinition.id,
      },
      updater: (store) => {
        deleteNode(store, 'Pagination_markingDefinitions', paginationOptions, markingDefinition.id);
      },
      onCompleted: () => {
        setDeleting(false);
        handleCloseDelete();
      },
    });
  };

  return (
    <div style={{ margin: 0 }}>
      <IconButton
        aria-label={t_i18n('Open menu')}
        onClick={handleOpen}
        aria-haspopup={disabled ? undefined : true}
        disabled={disabled}
        color="primary"
      >
        <MoreVert />
      </IconButton>
      <Menu
        anchorEl={anchorEl}
        open={Boolean(anchorEl)}
        onClose={handleClose}
      >
        <MenuItem onClick={handleOpenUpdate}>
          {t_i18n('Update')}
        </MenuItem>
        <MenuItem onClick={handleOpenDelete}>
          {t_i18n('Delete')}
        </MenuItem>
      </Menu>
      {updateMounted && (
        <QueryRenderer
          query={markingDefinitionEditionQuery}
          variables={{ id: markingDefinition.id }}
          render={({ props }) => {
            if (props) {
              return (
                <MarkingDefinitionEdition
                  markingDefinition={props.markingDefinition}
                  handleClose={handleCloseUpdate}
                  onExited={handleExitedUpdate}
                  open={displayUpdate}
                />
              );
            }
            return <div />;
          }}
        />
      )}
      <DeleteDialog
        deletion={deletion}
        submitDelete={submitDelete}
        message={t_i18n('Do you want to delete this marking definition?')}
      />
    </div>
  );
};

export default MarkingDefinitionPopover;
