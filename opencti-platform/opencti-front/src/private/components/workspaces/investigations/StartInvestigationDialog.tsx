import React, { useState } from 'react';
import Button from '@common/button/Button';
import { Alert, Checkbox, Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle, Input, MarkdownField, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import useMarkdownFieldLabels from '../../../../components/fields/useMarkdownFieldLabels';
import { isImeComposing } from '../../../../utils/domEvent';
import { investigationNameLength } from './investigationFromSelection';
import StartInvestigationNeighbors, { NeighborTypes } from './StartInvestigationNeighbors';
import type { KnownLink } from './InvestigationExpandDialogContent';
import type { InvestigationExpandNeighbors } from './InvestigationNeighborsRequest';

interface StartInvestigationDialogProps {
  defaultName: string;
  creating: boolean;
  error?: string;
  neighborSourceIds: string[];
  knownLinks: KnownLink[];
  selectedCount: number;
  onAdd: (name: string, description: string, neighbors?: InvestigationExpandNeighbors) => void;
  onClose: () => void;
}

const noNeighborTypes: NeighborTypes = { entityTypes: [], relationshipTypes: [] };

const StartInvestigationDialog = ({ defaultName, creating, error, neighborSourceIds, knownLinks, selectedCount, onAdd, onClose }: StartInvestigationDialogProps) => {
  const { t_i18n } = useFormatter();
  const markdownLabels = useMarkdownFieldLabels();
  const [name, setName] = useState(defaultName);
  const [description, setDescription] = useState('');
  const [includeNeighbors, setIncludeNeighbors] = useState(false);
  const [neighborTypes, setNeighborTypes] = useState(noNeighborTypes);
  const nameError = investigationNameLength(name.trim()) < 2 ? t_i18n('Name must be at least 2 characters') : undefined;
  const noTypeChosen = includeNeighbors && neighborTypes.entityTypes.length === 0 && neighborTypes.relationshipTypes.length === 0;

  const add = () => {
    if (nameError || creating || noTypeChosen) return;
    const neighbors = includeNeighbors ? {
      sourceIds: neighborSourceIds,
      entityTypes: neighborTypes.entityTypes.map((o) => o.value),
      relationshipTypes: neighborTypes.relationshipTypes.map((o) => o.value),
    } : undefined;
    onAdd(name.trim(), description, neighbors);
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
            <Checkbox
              label={t_i18n('Include first neighbors')}
              checked={includeNeighbors}
              disabled={creating}
              onCheckedChange={(checked) => {
                setIncludeNeighbors(checked === true);
                setNeighborTypes(noNeighborTypes);
              }}
            />
            {includeNeighbors && (
              <StartInvestigationNeighbors
                sourceIds={neighborSourceIds}
                knownLinks={knownLinks}
                selectedCount={selectedCount}
                value={neighborTypes}
                onChange={setNeighborTypes}
                disabled={creating}
              />
            )}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose} disabled={creating}>{t_i18n('Cancel')}</Button>
          <Button data-testid="start-investigation-add" onClick={add} disabled={!!nameError || creating || noTypeChosen}>{t_i18n('Add')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export default StartInvestigationDialog;
