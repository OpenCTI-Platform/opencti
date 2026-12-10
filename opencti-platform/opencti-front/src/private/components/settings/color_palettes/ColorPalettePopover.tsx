// TAS-1466 (US.8): the ⋮ menu of a row of the color palettes list.
import React, { UIEvent } from 'react';
import MoreVert from '@mui/icons-material/MoreVert';
import { IconButton, Menu, MenuContent, MenuItem, MenuTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';

interface ColorPalettePopoverProps {
  canManage: boolean;
  onUpdate: () => void;
  onDuplicate: () => void;
  onDelete: () => void;
}

const ColorPalettePopover = ({ canManage, onUpdate, onDuplicate, onDelete }: ColorPalettePopoverProps) => {
  const { t_i18n } = useFormatter();
  // The row is a link: a click in the menu must not open it
  const stop = (event: UIEvent) => event.stopPropagation();
  return (
    <span onClick={stop} onKeyDown={stop} role="presentation">
      <Menu>
        <MenuTrigger asChild>
          <IconButton variant="default" priority="tertiary" aria-label={t_i18n('Popover of actions')} icon={<MoreVert fontSize="small" />} />
        </MenuTrigger>
        <MenuContent align="end">
          <MenuItem disabled={!canManage} onSelect={onUpdate}>{t_i18n('Update')}</MenuItem>
          <MenuItem onSelect={onDuplicate}>{t_i18n('Duplicate')}</MenuItem>
          <MenuItem disabled={!canManage} onSelect={onDelete}>{t_i18n('Delete')}</MenuItem>
        </MenuContent>
      </Menu>
    </span>
  );
};

export default ColorPalettePopover;
