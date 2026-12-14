import React, { useEffect, useRef } from 'react';
import Button, { CustomButtonProps } from '@common/button/Button';
import { DrawerControlledDialProps } from '@components/common/drawer/Drawer';
import { CommonProps } from '@mui/material/OverridableComponent';
import { useFormatter } from './i18n';
import useDraftContext from '../utils/hooks/useDraftContext';
import { useGetCurrentUserAccessRight } from '../utils/authorizedMembers';
import { registerEntityEditionOpener } from './entityEditionOpener';

const EditEntityControlledDial = ({
  onOpen,
  color = 'primary',
  size = 'default',
  variant = 'primary',
  style,
  disabled = false,
}: CustomButtonProps & CommonProps & DrawerControlledDialProps) => {
  const { t_i18n } = useFormatter();
  const buttonLabel = t_i18n('Update');
  // Remove Update button in Draft context without the minimal right access "canEdit"
  const draftContext = useDraftContext();
  const currentAccessRight = useGetCurrentUserAccessRight(draftContext?.currentUserAccessRight);
  const canDisplayButton = !draftContext || currentAccessRight.canEdit;
  // Let other components (e.g. a blocked workflow transition) open the same drawer
  const onOpenRef = useRef(onOpen);
  useEffect(() => {
    onOpenRef.current = onOpen;
  });
  const canOpen = canDisplayButton && !disabled;
  useEffect(() => {
    if (!canOpen) return undefined;
    return registerEntityEditionOpener(() => onOpenRef.current());
  }, [canOpen]);
  return canDisplayButton ? (
    <Button
      onClick={onOpen}
      color={color}
      variant={variant}
      size={size}
      aria-label={buttonLabel}
      style={style}
      disabled={disabled}
    >
      {buttonLabel}
    </Button>
  ) : (
    <></>
  );
};

export default EditEntityControlledDial;
