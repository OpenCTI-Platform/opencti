import React, { FunctionComponent, useState } from 'react';
import { graphql } from 'react-relay';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import IconButton from '@common/button/IconButton';
import { MoreVertOutlined } from '@mui/icons-material';
import { useNavigate } from 'react-router';
import ToggleButton from '@mui/material/ToggleButton';
import MoreVert from '@mui/icons-material/MoreVert';
import { useFormatter } from '../../../../components/i18n';
import { QueryRenderer } from '../../../../relay/environment';
import ExternalReferenceEditionContainer from './ExternalReferenceEditionContainer';
import { ExternalReferencePopoverEditionQuery$data } from './__generated__/ExternalReferencePopoverEditionQuery.graphql';
import { deleteNodeFromId } from '../../../../utils/store';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useDeletion from '../../../../utils/hooks/useDeletion';
import DeleteDialog from '../../../../components/DeleteDialog';

export const externalReferencePopoverDeletionMutation = graphql`
  mutation ExternalReferencePopoverDeletionMutation($id: ID!) {
    externalReferenceEdit(id: $id) {
      delete
    }
  }
`;

const externalReferenceEditionQuery = graphql`
  query ExternalReferencePopoverEditionQuery($id: String!) {
    externalReference(id: $id) {
      ...ExternalReferenceEditionContainer_externalReference
    }
  }
`;

interface ExternalReferencePopoverProps {
  id: string;
  objectId?: string;
  handleRemove: (() => void) | undefined;
  isExternalReferenceAttachment?: boolean;
  variant?: string;
}

const ExternalReferencePopover: FunctionComponent<
  ExternalReferencePopoverProps
> = ({ id, objectId, handleRemove, isExternalReferenceAttachment, variant }) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const [anchorEl, setAnchorEl] = useState<Element | null>(null);
  const [displayEdit, setDisplayEdit] = useState(false);
  // The edition is only queried once asked for, not for every line of a list, then kept mounted
  // so that closing its drawer still lets the field being edited submit on blur
  const [editRequested, setEditRequested] = useState(false);
  const [commit] = useApiMutation(externalReferencePopoverDeletionMutation);
  const handleOpen = (event: React.SyntheticEvent) => {
    setAnchorEl(event.currentTarget);
  };
  const handleClose = () => {
    setAnchorEl(null);
  };
  const handleOpenUpdate = () => {
    setEditRequested(true);
    setDisplayEdit(true);
    handleClose();
  };
  const handleCloseUpdate = () => {
    setDisplayEdit(false);
  };
  const deletion = useDeletion({ handleClose });
  const { setDeleting, handleOpenDelete, handleCloseDelete } = deletion;
  const submitDelete = () => {
    setDeleting(true);
    commit({
      variables: {
        id,
      },
      updater: (store) => {
        if (handleRemove && objectId) {
          deleteNodeFromId(
            store,
            objectId,
            'Pagination_externalReferences',
            undefined,
            id,
          );
        }
      },
      onCompleted: () => {
        setDeleting(false);
        handleClose();
        if (handleRemove) {
          handleCloseDelete();
        } else {
          navigate('/dashboard/analyses/external_references');
        }
      },
    });
  };

  return (
    <>
      {variant === 'inLine' ? (
        <IconButton
          aria-label={t_i18n('Open menu')}
          onClick={handleOpen}
          aria-haspopup="true"
          size="small"
          variant="tertiary"
        >
          <MoreVertOutlined fontSize="small" />
        </IconButton>
      ) : (
        <ToggleButton
          value="popover"
          size="small"
          onClick={handleOpen}
        >
          <MoreVert fontSize="small" color="primary" />
        </ToggleButton>
      )}
      <Menu anchorEl={anchorEl} open={Boolean(anchorEl)} onClose={handleClose}>
        <MenuItem onClick={handleOpenUpdate}>{t_i18n('Update')}</MenuItem>
        {handleRemove && !isExternalReferenceAttachment && (
          <MenuItem
            onClick={() => {
              handleRemove();
              handleClose();
            }}
          >
            {t_i18n('Remove from this object')}
          </MenuItem>
        )}
        <MenuItem onClick={handleOpenDelete}>{t_i18n('Delete')}</MenuItem>
      </Menu>
      {editRequested && (
        <QueryRenderer
          query={externalReferenceEditionQuery}
          variables={{ id }}
          render={({
            props,
          }: {
            props: ExternalReferencePopoverEditionQuery$data;
          }) => {
            if (props && props.externalReference) {
              return (
                <ExternalReferenceEditionContainer
                  externalReference={props.externalReference}
                  handleClose={handleCloseUpdate}
                  open={displayEdit}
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
        message={t_i18n('Do you want to delete this external reference?')}
        warning={isExternalReferenceAttachment
          ? { message: t_i18n('This external reference is linked to a file. If you delete it, the file will be deleted as well.') }
          : undefined}
      />
    </>
  );
};

export default ExternalReferencePopover;
