import { OpenWithOutlined, Undo } from '@mui/icons-material';
import { useState } from 'react';
import { Dialog, DialogContent, DialogTitle, Text } from '@filigran/design-system';
import { useParams } from 'react-router';
import InvestigationExpandDialogContent, { InvestigationExpandDialogContentProps } from '@components/workspaces/investigations/InvestigationExpandDialogContent';
import { useInvestigationState } from '@components/workspaces/investigations/utils/useInvestigationState';
import InvestigationRollBackExpandDialog from '@components/workspaces/investigations/dialog/InvestigationRollBackExpandDialog';
import GraphToolbarItem from './GraphToolbarItem';
import { useFormatter } from '../../i18n';
import { useGraphContext } from '../GraphContext';
import useGraphInteractions from '../utils/useGraphInteractions';
import useGraphExpansion from '../utils/useGraphExpansion';
import { ObjectToParse } from '../utils/useGraphParser';

export interface GraphToolbarExpandToolsProps {
  onInvestigationExpand?: (newObjects: ObjectToParse[], signal?: AbortSignal) => Promise<void>;
  onInvestigationRollback?: () => void;
}

const GraphToolbarExpandTools = ({
  onInvestigationExpand,
  onInvestigationRollback,
}: GraphToolbarExpandToolsProps) => {
  const { workspaceId } = useParams();
  const { t_i18n } = useFormatter();

  const {
    containsExpandOp,
  } = useInvestigationState(workspaceId ?? '');

  const {
    graphData,
    readOnly,
    expandProgress,
    graphState: {
      selectedNodes,
      selectedLinks,
      isExpandOpen,
      showLinearProgress,
    },
  } = useGraphContext();

  const {
    setIsExpandOpen,
    resetFilters,
  } = useGraphInteractions();
  const { expand } = useGraphExpansion(onInvestigationExpand);

  const [rollBackOpen, setRollBackOpen] = useState(false);
  // The enrichment also clears the linear progress: a toolbar expansion still running keeps Expand disabled.
  const isExpanding = showLinearProgress || expandProgress !== undefined;

  const onRollbackExpand = () => {
    onInvestigationRollback?.();
  };

  const onExpand: InvestigationExpandDialogContentProps['onSubmit'] = async (
    { entity_types, relationship_types, reset_filters },
    { resetForm },
  ) => {
    if (entity_types.length === 0 && relationship_types.length === 0) {
      // Do not expand if nothing has been checked.
      return;
    }

    resetForm();
    const expanded = await expand(
      [...selectedNodes, ...selectedLinks].map((s) => s.id),
      entity_types.map((o) => o.value),
      relationship_types.map((o) => o.value),
    );
    if (expanded) {
      if (reset_filters) resetFilters();
      setRollBackOpen(false);
    }
  };

  if (readOnly) return null;

  return (
    <>
      <GraphToolbarItem
        Icon={<Undo />}
        color="primary"
        onClick={() => setRollBackOpen(true)}
        title={t_i18n('Restore the state of the graphic before the last expansion')}
        disabledReason={containsExpandOp() ? undefined : t_i18n('No expansion to roll back yet')}
      />

      <InvestigationRollBackExpandDialog
        isOpen={rollBackOpen}
        closeDialog={() => setRollBackOpen(false)}
        handleRollBackToPreExpansionState={onRollbackExpand}
      />

      <GraphToolbarItem
        Icon={<OpenWithOutlined />}
        color="primary"
        onClick={() => setIsExpandOpen(true)}
        title={t_i18n('Expand the selected entities')}
        disabled={isExpanding}
        disabledReason={selectedNodes.length === 0 ? t_i18n('Select entities first') : undefined}
      />

      <Dialog
        open={isExpandOpen && !isExpanding}
        onOpenChange={(isOpen) => setIsExpandOpen(isOpen)}
      >
        <DialogContent size="md">
          <DialogTitle>
            <Text variant="title-md">
              {t_i18n('Expand the selected entities')}
            </Text>
          </DialogTitle>
          <InvestigationExpandDialogContent
            links={graphData?.links ?? []}
            selectedNodes={selectedNodes}
            onSubmit={onExpand}
            onReset={() => setIsExpandOpen(false)}
          />
        </DialogContent>
      </Dialog>
    </>
  );
};

export default GraphToolbarExpandTools;
