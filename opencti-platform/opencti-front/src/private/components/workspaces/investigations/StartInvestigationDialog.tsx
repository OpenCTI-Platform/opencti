import React, { useState } from 'react';
import Button from '@common/button/Button';
import { Alert, Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle, Input, MarkdownField, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import useMarkdownFieldLabels from '../../../../components/fields/useMarkdownFieldLabels';
import { isImeComposing } from '../../../../utils/domEvent';
import { investigationNameLength } from './investigationFromSelection';

interface StartInvestigationDialogProps {
  defaultName: string;
  creating: boolean;
  error?: string;
  onAdd: (name: string, description: string) => void;
  onClose: () => void;
}

const StartInvestigationDialog = ({ defaultName, creating, error, onAdd, onClose }: StartInvestigationDialogProps) => {
  const { t_i18n } = useFormatter();
  const markdownLabels = useMarkdownFieldLabels();
  const [name, setName] = useState(defaultName);
  const [description, setDescription] = useState('');
  const nameError = investigationNameLength(name.trim()) < 2 ? t_i18n('Name must be at least 2 characters') : undefined;

  const add = () => {
    if (!nameError && !creating) onAdd(name.trim(), description);
  };

  return (
    <Dialog
      open
      onOpenChange={(isOpen) => {
        if (!isOpen && !creating) onClose();
      }}
    >
      <DialogContent size="md" data-testid="start-investigation-dialog">
        <DialogTitle>
          <Text as="span" variant="title-md">{t_i18n('Add to investigation')}</Text>
        </DialogTitle>
        <DialogBody>
          <div className="flex flex-col gap-4">
            {/* Inside the dialog, where a screen reader announces it: the page notification is outside */}
            {error && <Alert severity="error" title={error} />}
            <Input
              label={t_i18n('Name')}
              name="investigation-name"
              value={name}
              required
              disabled={creating}
              error={nameError}
              onChange={(event) => setName(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !isImeComposing(event)) {
                  event.preventDefault();
                  add();
                }
              }}
            />
            <MarkdownField
              label={t_i18n('Description')}
              name="investigation-description"
              value={description}
              disabled={creating}
              onValueChange={setDescription}
              // Links as text: the link warning MarkdownDisplay opens can't be used over this dialog
              renderPreview={(markdown) => <MarkdownDisplay content={markdown} remarkGfmPlugin commonmark removeLinks />}
              labels={markdownLabels}
            />
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose} disabled={creating}>{t_i18n('Cancel')}</Button>
          <Button data-testid="start-investigation-add" onClick={add} disabled={!!nameError || creating}>{t_i18n('Add')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export default StartInvestigationDialog;
