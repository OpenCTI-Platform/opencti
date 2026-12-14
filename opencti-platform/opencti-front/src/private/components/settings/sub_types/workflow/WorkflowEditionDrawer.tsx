import { Formik, Form } from 'formik';
import Drawer from '@components/common/drawer/Drawer';
import FormButtonContainer from '@common/form/FormButtonContainer';
import Button from '@common/button/Button';
import StatusForm from './StatusForm';
import TransitionForm from './TransitionForm';
import { useFormatter } from '../../../../../components/i18n';
import { useWorkflowForm } from './hooks/useWorkflowForm';
import { findTargetStatusExits, getUsedStatusTemplateIds, Status, Transition, WorkflowDataType } from './utils';
import { Node, Edge, useReactFlow } from 'reactflow';
import type { WorkflowScope } from '../SubTypeWorkflow';
import { OVERLAY_POPUP_Z_INDEX } from '../../../../../components/graph/utils/useGraphFullscreen';

export type WorkflowEditionFormValues = Status & Transition;
export type WorkflowFormStatus = {
  onAddObject: (type: keyof typeof WorkflowDataType, actionName?: string) => void;
  onDelete: () => void;
  onClose: () => void;
};

interface WorkflowEditionDrawerProps {
  open: boolean;
  selectedElement: Node | Edge;
  onClose: () => void;
  entityType: string;
  scope?: WorkflowScope;
  workflowStatusIds?: Record<string, string>;
  isFullscreen?: boolean;
}

const WorkflowEditionDrawer = ({ open, selectedElement, onClose, entityType, scope, workflowStatusIds, isFullscreen }: WorkflowEditionDrawerProps) => {
  const { t_i18n } = useFormatter();
  const {
    drawerTitle,
    isStatus,
    isNewStatus,
    onSubmit,
    onDelete,
    validationSchema,
  } = useWorkflowForm(selectedElement, onClose);
  const { getNodes, getEdges } = useReactFlow();
  const targetStatusExits = selectedElement && !isStatus ? findTargetStatusExits(selectedElement.id, getNodes(), getEdges()) : undefined;

  const usedStatusTemplateIds = isStatus ? getUsedStatusTemplateIds(getNodes(), selectedElement?.id) : undefined;

  return (
    <Drawer title={drawerTitle} open={open} onClose={onClose} zIndex={isFullscreen ? OVERLAY_POPUP_Z_INDEX : undefined}>
      {selectedElement && (
        <Formik<WorkflowEditionFormValues>
          initialValues={selectedElement.data}
          onSubmit={onSubmit}
          validationSchema={validationSchema}
          initialStatus={{ onDelete } as WorkflowFormStatus}
        >
          {({ submitForm, isSubmitting }) => (
            <Form style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              {isStatus
                ? (<StatusForm entityType={entityType} scope={scope} workflowStatusIds={workflowStatusIds} usedStatusTemplateIds={usedStatusTemplateIds} />)
                : (<TransitionForm entityType={entityType} targetStatusExits={targetStatusExits} />)}
              <FormButtonContainer>
                {isNewStatus ? (
                  <Button data-testid="workflow-edition-cancel-button" variant="secondary" onClick={onDelete} disabled={isSubmitting}>
                    {t_i18n('Cancel')}
                  </Button>
                ) : (
                  <Button
                    data-testid="workflow-edition-delete-button"
                    intent="destructive"
                    variant="secondary"
                    onClick={onDelete}
                    disabled={isSubmitting}
                  >
                    {t_i18n('Delete')}
                  </Button>
                )}
                <Button data-testid="workflow-edition-submit-button" color="secondary" onClick={submitForm} disabled={isSubmitting}>
                  {isNewStatus ? t_i18n('Add') : t_i18n('Update')}
                </Button>
              </FormButtonContainer>
            </Form>
          )}
        </Formik>
      )}
    </Drawer>
  );
};

export default WorkflowEditionDrawer;
