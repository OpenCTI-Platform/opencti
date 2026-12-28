import DrawerHeader from '@common/drawer/DrawerHeader';
import DrawerMUI from '@mui/material/Drawer';
import { styled, useTheme } from '@mui/material/styles';
import { fdsLayerClass, layerInputVars, SURFACE_LAYER } from '../../../../utils/fdsLayer';
import React, { CSSProperties, forwardRef, isValidElement, useEffect, useId, useState } from 'react';
import { SubscriptionAvatars } from '../../../../components/Subscription';
import type { Theme } from '../../../../components/Theme';
import useAuth from '../../../../utils/hooks/useAuth';
import { GenericContext } from '../model/GenericContextModel';
import { Stack, SxProps } from '@mui/material';

export type DrawerSize = 'small' | 'medium' | 'large' | 'extraLarge';

const Container = styled('div')(({ theme }) => ({
  padding: theme.spacing(3),
  height: '100%',
  overflowY: 'auto',
  display: 'flex',
  flexDirection: 'column',
  gap: theme.spacing(2),
}));

export interface DrawerControlledDialProps {
  onOpen: () => void;
  onClose?: () => void;
}
export type DrawerControlledDialType = ({ onOpen, onClose }: DrawerControlledDialProps) => React.ReactElement;

interface DrawerProps {
  title: string;
  children?:
  | ((props: { onClose: () => void }) => React.ReactElement)
  | React.ReactElement
  | null;
  open?: boolean;
  onClose?: () => void;
  // Called once the closing slide is over. A parent that mounts the drawer only while it is shown unmounts it
  // here rather than on close: until then the focus is restored outside the drawer, so a field being edited
  // gets its blur (and submits) before it unmounts, even when the drawer is closed with Escape.
  onExited?: () => void;
  context?: readonly (GenericContext | null)[] | null;
  header?: React.ReactElement;
  subHeader?: {
    right?: React.ReactElement[];
    left?: React.ReactElement[];
  };
  controlledDial?: DrawerControlledDialType;
  containerStyle?: CSSProperties;
  disabled?: boolean;
  size?: DrawerSize;
  sx?: SxProps;
  disableBackdropClose?: boolean;
  // Lets the focus leave the drawer, for a design system (Radix) dialog opened from it: two focus traps
  // pulling the focus back to their own content recurse until "Maximum call stack size exceeded".
  disableEnforceFocus?: boolean;
  // Layer of the drawer; raised by a parent laid over the whole window (full screen).
  zIndex?: number;
}

const getDrawerWidth = (size: DrawerSize) => {
  switch (size) {
    case 'small': return '420px';
    case 'medium': return '640px';
    case 'large': return '960px';
    case 'extraLarge': return '90vw';
  }
};

// eslint-disable-next-line react/display-name
const Drawer = forwardRef<HTMLDivElement, DrawerProps>(({
  title,
  children,
  open: defaultOpen = false,
  onClose,
  onExited,
  context,
  header,
  subHeader,
  controlledDial,
  containerStyle,
  size = 'large',
  disableBackdropClose = false,
  disableEnforceFocus = false,
  zIndex = 1202,
}: DrawerProps, ref) => {
  const {
    bannerSettings: { bannerHeightNumber },
  } = useAuth();

  const theme = useTheme<Theme>();
  const titleId = useId();
  const [open, setOpen] = useState(defaultOpen);
  useEffect(() => {
    if (open !== defaultOpen) {
      setOpen(defaultOpen);
    }
  }, [defaultOpen]);

  const handleClose = () => {
    onClose?.();
    setOpen(false);
  };

  let component;
  if (children) {
    if (typeof children === 'function') {
      component = children({ onClose: handleClose });
    } else if (isValidElement(children) && children.type === React.Fragment) {
      // Fragments don't accept props, so we can't pass onClose to them
      component = children;
    } else {
      component = React.cloneElement(children as React.ReactElement, {
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-ignore
        onClose: handleClose,
      });
    }
  }

  const renderSubHeader = () => {
    if (!subHeader) return null;

    if (subHeader.left && subHeader.right) {
      return (
        <Stack
          direction="row"
          sx={{
            justifyContent: 'space-between',
          }}
        >
          <Stack
            direction="row"
            sx={{
              gap: 1,
            }}
          >
            {subHeader.left}
          </Stack>
          <Stack
            direction="row"
            sx={{
              gap: 1,
            }}
          >
            {subHeader.right}
          </Stack>
        </Stack>
      );
    }

    if (subHeader.left && !subHeader.right) {
      return (
        <Stack
          direction="row"
          sx={{
            gap: 1,
          }}
        >
          {subHeader.left}
        </Stack>
      );
    }

    if (!subHeader.left && subHeader.right) {
      return (
        <Stack
          direction="row"
          sx={{
            gap: 1,
            justifyContent: 'flex-end',
          }}
        >
          {subHeader.right}
        </Stack>
      );
    }
  };

  return (
    <>
      {controlledDial && (
        // issue with calling controlledDial as function, so all hooks inside controlledDial func are counted
        // as Drawer hook list, when undefined, the hooks disapear, breaks the rules of hooks
        // -> creating new element will separate component with isolated hooks tree
        React.createElement(controlledDial, { onOpen: () => setOpen(true), onClose: handleClose })
      )}
      <DrawerMUI
        open={open}
        anchor="right"
        variant="temporary"
        elevation={1}
        disableEnforceFocus={disableEnforceFocus}
        onClose={disableBackdropClose
          ? (_, reason) => {
              if (reason !== 'backdropClick') {
                handleClose();
              }
            }
          : handleClose}
        sx={{
          zIndex,
        }}
        slotProps={{
          transition: { onExited },
          paper: {
            ref,
            className: fdsLayerClass(SURFACE_LAYER),
            'aria-modal': 'true',
            'aria-labelledby': titleId,
            role: 'dialog',
            sx: {
              ...layerInputVars,
              minHeight: '100vh',
              width: getDrawerWidth(size),
              position: 'fixed',
              overflow: 'hidden',
              transition: theme.transitions.create('width', {
                easing: theme.transitions.easing.sharp,
                duration: theme.transitions.duration.enteringScreen,
              }),
              paddingTop: `${bannerHeightNumber}px`,
              paddingBottom: `${bannerHeightNumber}px`,
              backgroundColor: 'var(--bg-elevation-default)',
            },
          },
        }}
      >
        <DrawerHeader
          title={title}
          titleId={titleId}
          endContent={(
            <>
              {context && <SubscriptionAvatars context={context} />}
              {header}
            </>
          )}
          onClose={handleClose}
        />

        <Container
          style={{
            ...containerStyle,
            backgroundColor: 'var(--bg-elevation-default)',
          }}
        >
          {renderSubHeader()}
          {component}
        </Container>
      </DrawerMUI>
    </>
  );
});

export default Drawer;
