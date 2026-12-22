import React, { useState } from 'react';
import { graphql } from 'react-relay';
import { Alert, Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogTitle, Spinner, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../../components/i18n';
import { MESSAGING$ } from '../../../../../relay/environment';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { readTypeChangeBlock, type TypeChangeBlock } from './typeChangePreviewUtils';
import { StopRedirectDialogMutation } from './__generated__/StopRedirectDialogMutation.graphql';

const stopRedirectMutation = graphql`
  mutation StopRedirectDialogMutation($id: ID!, $absorbedId: String!) {
    stixDomainObjectEdit(id: $id) {
      stopRedirect(absorbedId: $absorbedId) {
        id
        x_opencti_stix_ids
      }
    }
  }
`;

interface StopRedirectDialogProps {
  entity: { id: string; entity_type: string; name: string };
  absorbed: { id: string; entity_type: string; name: string };
  onClose: () => void;
  onStopped: () => void;
}

const StopRedirectDialog = ({ entity, absorbed, onClose, onStopped }: StopRedirectDialogProps) => {
  const { t_i18n } = useFormatter();
  const [commit, stopping] = useApiMutation<StopRedirectDialogMutation>(stopRedirectMutation);
  const [failure, setFailure] = useState<{ message?: string } | null>(null);
  const type = t_i18n(`entity_${absorbed.entity_type}`);

  const failureMessage = (block: TypeChangeBlock) => {
    switch (block.kind) {
      case 'locked':
        return t_i18n('Another operation is running on this entity. Try again in a moment.');
      case 'confidence':
        return t_i18n('Your confidence level is too low to update it. Contact someone with a higher confidence level.');
      case 'other':
        return block.message;
      default:
        return undefined;
    }
  };

  const handleConfirm = () => {
    setFailure(null);
    commit({
      variables: { id: entity.id, absorbedId: absorbed.id },
      onCompleted: () => {
        MESSAGING$.notifySuccess(t_i18n('The redirect has been stopped'));
        onStopped();
      },
      // Shown here: nothing changed, the user can try again
      onError: (error) => setFailure({ message: failureMessage(readTypeChangeBlock(error)) }),
    });
  };

  return (
    <Dialog
      open
      onOpenChange={(isOpen) => {
        if (!isOpen && !stopping) onClose();
      }}
    >
      <DialogContent size="sm">
        <DialogTitle>
          <Text as="span" variant="title-md">{t_i18n('Stop redirecting {type} {name}?', { values: { type, name: absorbed.name } })}</Text>
        </DialogTitle>
        <DialogBody>
          <div className="flex flex-col gap-4">
            <DialogDescription>
              {t_i18n('Future imports of this {type} will create a new, separate entity.', { values: { type } })}
            </DialogDescription>
            <Alert
              severity="warning"
              title={t_i18n('Nothing moves back')}
              description={t_i18n('Relations, fields, history and notes stay on {type} {name}.', {
                values: { type: t_i18n(`entity_${entity.entity_type}`), name: entity.name },
              })}
            />
            {failure && <Alert severity="error" title={t_i18n('The redirect could not be stopped')} description={failure.message} />}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose} disabled={stopping}>{t_i18n('Cancel')}</Button>
          <Button intent="destructive" onClick={handleConfirm} disabled={stopping} startIcon={stopping ? <Spinner label={t_i18n('Loading')} /> : undefined}>
            {t_i18n('Stop redirect')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export default StopRedirectDialog;
