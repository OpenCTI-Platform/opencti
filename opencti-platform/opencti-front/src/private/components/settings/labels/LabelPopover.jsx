import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import MoreVert from '@mui/icons-material/MoreVert';
import DialogActions from '@mui/material/DialogActions';
import DialogContentText from '@mui/material/DialogContentText';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import { styled } from '@mui/material/styles';
import * as PropTypes from 'prop-types';
import { Component } from 'react';
import { graphql } from 'react-relay';
import inject18n from '../../../../components/i18n';
import { commitMutation } from '../../../../relay/environment';
import { deleteNode } from '../../../../utils/store';
import LabelEdition from './LabelEdition';
import { IconButton } from '@filigran/design-system';

const Container = styled('div')({
  margin: 0,
});

const labelPopoverDeletionMutation = graphql`
  mutation LabelPopoverDeletionMutation($id: ID!) {
    labelEdit(id: $id) {
      delete
    }
  }
`;

class LabelPopover extends Component {
  constructor(props) {
    super(props);
    this.state = {
      anchorEl: null,
      displayUpdate: false,
      // The edition (and its subscription) is mounted while its drawer is shown, until its closing slide ends
      updateMounted: false,
      displayDelete: false,
      deleting: false,
    };
  }

  handleOpen(event) {
    this.setState({ anchorEl: event.currentTarget });
  }

  handleClose() {
    this.setState({ anchorEl: null });
  }

  handleOpenUpdate() {
    this.setState({ displayUpdate: true, updateMounted: true });
    this.handleClose();
  }

  handleCloseUpdate() {
    this.setState({ displayUpdate: false });
  }

  handleExitedUpdate() {
    this.setState({ updateMounted: false });
  }

  handleOpenDelete() {
    this.setState({ displayDelete: true });
    this.handleClose();
  }

  handleCloseDelete() {
    this.setState({ displayDelete: false });
  }

  submitDelete() {
    this.setState({ deleting: true });
    commitMutation({
      mutation: labelPopoverDeletionMutation,
      variables: {
        id: this.props.label.id,
      },
      updater: (store) => deleteNode(
        store,
        'Pagination_labels',
        this.props.paginationOptions,
        this.props.label.id,
      ),
      onCompleted: () => {
        this.setState({ deleting: false });
        this.handleCloseDelete();
      },
    });
  }

  render() {
    const { t } = this.props;
    return (
      <Container>
        <IconButton
          variant="default"
          priority="tertiary"
          aria-label={t('Open menu')}
          onClick={this.handleOpen.bind(this)}
          aria-haspopup="true"
          color="primary"
          icon={<MoreVert />}
        />
        <Menu
          anchorEl={this.state.anchorEl}
          open={Boolean(this.state.anchorEl)}
          onClose={this.handleClose.bind(this)}
        >
          <MenuItem onClick={this.handleOpenUpdate.bind(this)}>
            {t('Update')}
          </MenuItem>
          <MenuItem onClick={this.handleOpenDelete.bind(this)}>
            {t('Delete')}
          </MenuItem>
        </Menu>
        {this.state.updateMounted && (
          <LabelEdition
            label={this.props.label}
            handleClose={this.handleCloseUpdate.bind(this)}
            onExited={this.handleExitedUpdate.bind(this)}
            open={this.state.displayUpdate}
          />
        )}
        <Dialog
          open={this.state.displayDelete}
          onClose={this.handleCloseDelete.bind(this)}
          title={t('Are you sure?')}
          size="small"
        >
          <DialogContentText>
            {t('Do you want to delete this label?')}
          </DialogContentText>
          <DialogActions>
            <Button
              variant="secondary"
              onClick={this.handleCloseDelete.bind(this)}
              disabled={this.state.deleting}
            >
              {t('Cancel')}
            </Button>
            <Button
              onClick={this.submitDelete.bind(this)}
              disabled={this.state.deleting}
            >
              {t('Confirm')}
            </Button>
          </DialogActions>
        </Dialog>
      </Container>
    );
  }
}

LabelPopover.propTypes = {
  label: PropTypes.object,
  paginationOptions: PropTypes.object,
  t: PropTypes.func,
};

export default inject18n(LabelPopover);
