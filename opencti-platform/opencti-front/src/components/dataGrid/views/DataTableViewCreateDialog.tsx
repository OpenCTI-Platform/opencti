import React, { useRef, useState } from 'react';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import DialogActions from '@mui/material/DialogActions';
import { Input } from '@filigran/design-system';
import { useFormatter } from '../../i18n';

type DataTableViewCreateDialogProps = {
  isOpen: boolean;
  isSaving: boolean;
  onClose: () => void;
  onSubmit: (name: string) => void;
};

const DataTableViewCreateDialog = ({ isOpen, isSaving, onClose, onSubmit }: DataTableViewCreateDialogProps) => {
  const { t_i18n } = useFormatter();
  const nameInputRef = useRef<HTMLInputElement | null>(null);
  const [name, setName] = useState('');
  const trimmedName = name.trim();
  const canSubmit = trimmedName.length >= 2 && !isSaving;

  return (
    <Dialog
      open={isOpen}
      onClose={onClose}
      size="medium"
      title={t_i18n('Save as new view')}
      slotProps={{
        // The transition mounts asynchronously: wait for it to fully enter before focusing.
        transition: { onEntered: () => nameInputRef.current?.focus() },
      }}
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (canSubmit) onSubmit(trimmedName);
        }}
      >
        <Input
          ref={nameInputRef}
          label={t_i18n('Name')}
          placeholder={t_i18n('My view')}
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
        <DialogActions>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
          <Button type="submit" disabled={!canSubmit}>{t_i18n('Save')}</Button>
        </DialogActions>
      </form>
    </Dialog>
  );
};

export default DataTableViewCreateDialog;
