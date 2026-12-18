import { Button, DialogBody, DialogFooter, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../../components/i18n';

interface InvestigationEnrichmentExpandEmptyProps {
  onClose: () => void;
  onDismiss: () => void;
  canEdit: boolean;
}

const InvestigationEnrichmentExpandEmpty = ({
  onClose,
  onDismiss,
  canEdit,
}: InvestigationEnrichmentExpandEmptyProps) => {
  const { t_i18n } = useFormatter();

  return (
    <>
      <DialogBody>
        <Text variant="content-base-bold">
          {t_i18n('Nothing to add to the graph')}
        </Text>
      </DialogBody>

      <DialogFooter>
        <Button
          priority="secondary"
          onClick={onClose}
        >
          {t_i18n('Cancel')}
        </Button>
        <Button
          priority="primary"
          onClick={onDismiss}
          disabled={!canEdit}
        >
          {t_i18n('Mark as reviewed')}
        </Button>
      </DialogFooter>
    </>
  );
};

export default InvestigationEnrichmentExpandEmpty;
