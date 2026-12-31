/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React, { UIEvent, useState } from 'react';
import MoreVert from '@mui/icons-material/MoreVert';
import { Menu, MenuItem, PopoverProps, ToggleButton } from '@mui/material';
import { graphql, useFragment } from 'react-relay';
import { useNavigate } from 'react-router';
import { PirPopoverFragment$key } from './__generated__/PirPopoverFragment.graphql';
import { useFormatter } from '../../../components/i18n';
import stopEvent from '../../../utils/domEvent';
import PirDeletion from './PirDeletion';

const popoverFragment = graphql`
  fragment PirPopoverFragment on Pir {
    id
  }
`;

interface PirPopoverProps {
  data: PirPopoverFragment$key;
}

const PirPopover = ({ data }: PirPopoverProps) => {
  const navigate = useNavigate();
  const { t_i18n } = useFormatter();
  const [anchorEl, setAnchorEl] = useState<PopoverProps['anchorEl']>();

  const { id } = useFragment(popoverFragment, data);

  const onOpenMenu = (e: UIEvent) => {
    stopEvent(e);
    setAnchorEl(e.currentTarget);
  };

  const onCloseMenu = (e: UIEvent) => {
    stopEvent(e);
    setAnchorEl(undefined);
  };

  return (
    <>
      <ToggleButton
        onClick={onOpenMenu}
        value="open-menu"
        size="small"
        aria-label={t_i18n('Popover of actions')}
      >
        <MoreVert fontSize="small" color="primary" />
      </ToggleButton>

      <Menu anchorEl={anchorEl} open={Boolean(anchorEl)} onClose={onCloseMenu}>
        <PirDeletion
          pirId={id}
          onDeleteComplete={() => navigate('/dashboard/pirs')}
        >
          {({ handleOpenDelete, deleting }) => (
            <MenuItem onClick={handleOpenDelete} disabled={deleting}>
              {t_i18n('Delete')}
            </MenuItem>
          )}
        </PirDeletion>
      </Menu>
    </>
  );
};

export default PirPopover;
