import React, { ComponentProps, useCallback, useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { commitLocalUpdate } from 'relay-runtime';
import { Link, useNavigate } from 'react-router';
import { Alert, Chip, Paper, ProgressBar, Radio, RadioGroup, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Drawer from '../../drawer/Drawer';
import FormButtonContainer from '../../../../../components/common/form/FormButtonContainer';
import ItemMarkings from '../../../../../components/ItemMarkings';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import { useFormatter } from '../../../../../components/i18n';
import { environment, fetchQuery, MESSAGING$ } from '../../../../../relay/environment';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { resolveLink } from '../../../../../utils/Entity';
import { truncate } from '../../../../../utils/String';
import TypeChangePreviewDetails from './TypeChangePreviewDetails';
import TypeChangePreviewRelations from './TypeChangePreviewRelations';
import { contentSummary, contentTotal, fieldsSummary, raisedMarkings, readTypeChangeBlock, relationsSummary, type TypeChangeBlock } from './typeChangePreviewUtils';
import {
  StixDomainObjectsCrossTypeMergeDrawerPreviewQuery,
  StixDomainObjectsCrossTypeMergeDrawerPreviewQuery$data,
} from './__generated__/StixDomainObjectsCrossTypeMergeDrawerPreviewQuery.graphql';
import { StixDomainObjectsCrossTypeMergeDrawerMutation } from './__generated__/StixDomainObjectsCrossTypeMergeDrawerMutation.graphql';
import { StixDomainObjectsCrossTypeMergeDrawerTaskQuery } from './__generated__/StixDomainObjectsCrossTypeMergeDrawerTaskQuery.graphql';

// Merge two entities of different types of the same group (opencti#3571, opencti#20691):
// Step 1 picks the survivor (whose type wins); Step 2 reviews what happens to every field, relation and container,
// then runs the merge in a background task whose progress is followed until the survivor opens.

const mergePreviewQuery = graphql`
  query StixDomainObjectsCrossTypeMergeDrawerPreviewQuery($survivorId: String!, $sourceId: String!) {
    stixDomainObjectsMergePreview(survivorId: $survivorId, sourceId: $sourceId) {
      sourceId
      sourceType
      targetType
      survivorId
      hasHiddenContent
      fields {
        name
        label
        kind
        status
        value
        sourceValue
        survivorValue
      }
      relationsSummary {
        kept
        changed
        relatedTo
        removed
      }
      relationGroups {
        action
        relationshipType
        newRelationshipType
        otherType
        otherId
        side
        count
        combined
      }
      content {
        entityType
        count
      }
    }
  }
`;

const crossTypeMergeMutation = graphql`
  mutation StixDomainObjectsCrossTypeMergeDrawerMutation($id: ID!, $newType: String!, $mergeInto: String!) {
    stixDomainObjectEdit(id: $id) {
      changeType(newType: $newType, mergeInto: $mergeInto) {
        id
      }
    }
  }
`;

const taskQuery = graphql`
  query StixDomainObjectsCrossTypeMergeDrawerTaskQuery($id: String!) {
    backgroundTask(id: $id) {
      id
      completed
      task_processed_number
      task_expected_number
      ... on ListTask {
        task_resumed_by
      }
      work {
        errors {
          message
          source
        }
      }
    }
  }
`;

const TASK_POLL_INTERVAL = 2000;
const TASK_MAX_READ_FAILURES = 5;
export const MERGE_PREVIEW_TIMEOUT = 30000;

type MergePreview = NonNullable<StixDomainObjectsCrossTypeMergeDrawerPreviewQuery$data['stixDomainObjectsMergePreview']>;

export interface CrossTypeMergeEntity {
  id: string;
  entity_type: string;
  name: string;
  description?: string | null;
  x_opencti_description?: string | null;
  aliases?: readonly string[] | null;
  x_opencti_aliases?: readonly string[] | null;
  createdBy?: { name?: string | null } | null;
  objectMarking?: ComponentProps<typeof ItemMarkings>['markingDefinitions'];
}

interface TaskProgress {
  id: string;
  processed: number;
  expected: number;
  error?: string;
  // The merge itself is done, but the inference rules could not all be applied after it
  merged?: boolean;
  lost?: boolean;
}

const MergeBlockAlert = ({ block, onRetry }: { block: TypeChangeBlock; onRetry: () => void }) => {
  const { t_i18n } = useFormatter();
  switch (block.kind) {
    case 'confidence':
      return (
        <Alert
          severity="error"
          title={t_i18n('The entities can\'t be merged')}
          description={t_i18n('Your confidence level is too low to update it. Contact someone with a higher confidence level.')}
        />
      );
    case 'access_required':
    case 'restricted':
      return (
        <Alert
          severity="error"
          title={t_i18n('Cannot access all entities for merging')}
        />
      );
    case 'workflow_pending':
      return (
        <Alert
          severity="error"
          title={t_i18n('You can\'t change the type of this entity.')}
          description={t_i18n('A workflow transition of this entity is still running.')}
        />
      );
    case 'locked':
      return (
        <Alert
          severity="error"
          title={t_i18n('The entities can\'t be merged')}
          description={t_i18n('Another operation is running on this entity. Try again in a moment.')}
        />
      );
    case 'unavailable':
      return (
        <Alert
          severity="error"
          title={t_i18n('The relations could not be loaded')}
          action={(
            <Button variant="secondary" size="small" onClick={onRetry}>
              {t_i18n('Retry')}
            </Button>
          )}
        />
      );
    default:
      return (
        <Alert
          severity="error"
          title={t_i18n('The entities can\'t be merged')}
          description={block.kind === 'other' ? block.message : undefined}
        />
      );
  }
};

const StepHeader = ({ step, absorbed, survivor }: { step: 1 | 2; absorbed: CrossTypeMergeEntity; survivor: CrossTypeMergeEntity }) => {
  const { t_i18n } = useFormatter();
  const sourceLabel = t_i18n(`entity_${absorbed.entity_type}`);
  const targetLabel = t_i18n(`entity_${survivor.entity_type}`);
  return (
    <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <Chip severity={step === 1 ? 'info' : 'neutral'} label={step === 1 ? '1' : '✓'} />
        <Text variant={step === 1 ? 'content-compact-bold' : 'content-compact'}>
          {t_i18n('Choose the entity to keep')}
        </Text>
      </div>
      <Text variant="content-caption">→</Text>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <Chip severity={step === 2 ? 'info' : 'neutral'} label="2" />
        <Text variant={step === 2 ? 'content-compact-bold' : 'content-compact'}>
          {t_i18n('Review changes')}
        </Text>
      </div>
      {step === 2 && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto', flexWrap: 'wrap' }}>
          <Tag label={sourceLabel} />
          <Text variant="content-compact">{absorbed.name}</Text>
          <Text variant="content-caption">→</Text>
          <Tag label={targetLabel} />
          <Text variant="content-compact">{survivor.name}</Text>
        </div>
      )}
    </div>
  );
};

// "failed": the entities are still there, to merge again
type DrawerStep = 1 | 2 | 'task' | 'failed';

interface CrossTypeMergeContentProps {
  entities: ReadonlyArray<CrossTypeMergeEntity>;
  initialSurvivorId?: string;
  initialStep: 1 | 2;
  onClose: () => void;
  onStepChange: (step: DrawerStep) => void;
  onBack?: () => void;
}

const CrossTypeMergeContent = ({
  entities,
  initialSurvivorId,
  initialStep,
  onClose,
  onStepChange,
  onBack,
}: CrossTypeMergeContentProps) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const [step, setStep] = useState<1 | 2>(initialStep);
  const [survivorId, setSurvivorId] = useState<string>(
    initialSurvivorId && entities.some((e) => e.id === initialSurvivorId) ? initialSurvivorId : (entities[0]?.id ?? ''),
  );
  const [preview, setPreview] = useState<MergePreview | null>(null);
  const [block, setBlock] = useState<TypeChangeBlock | null>(null);
  const [loading, setLoading] = useState(false);
  const [previewAttempt, setPreviewAttempt] = useState(0);
  const [task, setTask] = useState<TaskProgress | null>(null);
  const [commitMerge, merging] = useApiMutation<StixDomainObjectsCrossTypeMergeDrawerMutation>(crossTypeMergeMutation);
  const polling = useRef<ReturnType<typeof setTimeout>>(undefined);
  const closed = useRef(false);

  const survivor = entities.find((e) => e.id === survivorId) ?? entities[0];
  const absorbed = entities.find((e) => e.id !== survivor?.id);

  useEffect(() => {
    closed.current = false;
    return () => {
      closed.current = true;
      clearTimeout(polling.current);
    };
  }, []);

  const failed = !!task?.error && !task.merged;
  useEffect(() => {
    if (failed) onStepChange('failed');
    else onStepChange(task ? 'task' : step);
  }, [step, task, failed, onStepChange]);

  // Step 2: compute the preview without writing anything
  useEffect(() => {
    if (step !== 2 || !survivor || !absorbed) return undefined;
    let cancelled = false;
    setLoading(true);
    setPreview(null);
    setBlock(null);
    const settle = (onSettled: () => void) => {
      if (cancelled) return;
      cancelled = true;
      clearTimeout(timeout);
      onSettled();
      setLoading(false);
    };
    const timeout = setTimeout(() => settle(() => setBlock({ kind: 'unavailable' })), MERGE_PREVIEW_TIMEOUT);
    fetchQuery<StixDomainObjectsCrossTypeMergeDrawerPreviewQuery>(
      mergePreviewQuery,
      { survivorId: survivor.id, sourceId: absorbed.id },
      { fetchPolicy: 'network-only' },
    )
      .toPromise()
      .then((data) => settle(() => setPreview(data?.stixDomainObjectsMergePreview ?? null)))
      .catch((error) => settle(() => setBlock(readTypeChangeBlock(error))));
    return () => {
      cancelled = true;
      clearTimeout(timeout);
    };
  }, [step, survivor?.id, absorbed?.id, previewAttempt]);

  if (entities.length > 2) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Alert severity="error" title={t_i18n('Only two entities can be merged when their types differ')} />
        <FormButtonContainer>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Close')}</Button>
        </FormButtonContainer>
      </div>
    );
  }
  if (!survivor || !absorbed) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Alert severity="error" title={t_i18n('Cannot access all entities for merging')} />
        <FormButtonContainer>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Close')}</Button>
        </FormButtonContainer>
      </div>
    );
  }

  const sourceLabel = t_i18n(`entity_${absorbed.entity_type}`);
  const targetLabel = t_i18n(`entity_${survivor.entity_type}`);

  const openSurvivor = () => {
    commitLocalUpdate(environment, (store) => {
      store.delete(absorbed.id);
    });
    onClose();
    navigate(`${resolveLink(survivor.entity_type)}/${survivor.id}`);
  };

  const followTask = (taskId: string, failedReads = 0) => {
    const stopFollowing = () => setTask((previous) => ({ ...(previous ?? { id: taskId, processed: 0, expected: 0 }), lost: true }));
    fetchQuery<StixDomainObjectsCrossTypeMergeDrawerTaskQuery>(taskQuery, { id: taskId }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => {
        if (closed.current) return;
        const current = data?.backgroundTask;
        if (!current) {
          stopFollowing();
          return;
        }
        const processed = current.task_processed_number ?? 0;
        const expected = current.task_expected_number ?? 0;
        if (!current.completed) {
          setTask({ id: taskId, processed, expected });
          polling.current = setTimeout(() => followTask(taskId), TASK_POLL_INTERVAL);
          return;
        }
        const workError = current.work?.errors?.find((e) => e?.message);
        const error = workError?.message ?? undefined;
        const resumedBy = current.task_resumed_by ?? undefined;
        if (resumedBy) {
          setTask({ id: resumedBy, processed, expected });
          polling.current = setTimeout(() => followTask(resumedBy), TASK_POLL_INTERVAL);
          return;
        }
        if (error) {
          // Listed on the survivor: the absorbed entity is already merged, only the inferences are incomplete
          setTask({ id: taskId, processed, expected, error, merged: workError?.source === survivor.id });
          return;
        }
        MESSAGING$.notifySuccess(
          t_i18n('{source} {sourceName} is merged into {target} {targetName}', {
            values: { source: sourceLabel, sourceName: absorbed.name, target: targetLabel, targetName: survivor.name },
          }),
        );
        openSurvivor();
      })
      .catch(() => {
        if (closed.current) return;
        if (failedReads + 1 >= TASK_MAX_READ_FAILURES) {
          stopFollowing();
          return;
        }
        polling.current = setTimeout(() => followTask(taskId, failedReads + 1), TASK_POLL_INTERVAL);
      });
  };

  const handleConfirmMerge = () => {
    commitMerge({
      variables: { id: absorbed.id, newType: survivor.entity_type, mergeInto: survivor.id },
      onCompleted: (response) => {
        if (closed.current) return;
        const taskId = response.stixDomainObjectEdit?.changeType?.id;
        if (!taskId) return;
        setTask({ id: taskId, processed: 0, expected: 0 });
        followTask(taskId);
      },
      onError: (error) => {
        if (closed.current) return;
        setBlock(readTypeChangeBlock(error));
      },
    });
  };

  if (task) {
    const percent = task.expected > 0 ? Math.round((task.processed / task.expected) * 100) : 0;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Text variant="content-base">
          {t_i18n('Merging {source} {sourceName} into {target} {targetName}…', {
            values: { source: sourceLabel, sourceName: absorbed.name, target: targetLabel, targetName: survivor.name },
          })}
        </Text>
        <ProgressBar value={percent} aria-label={t_i18n('Progress of the merge')} tone={task.error && !task.merged ? 'error' : 'default'} />
        {task.expected > 0 && <Text variant="content-caption">{`${task.processed} / ${task.expected}`}</Text>}
        {task.error && !task.merged && <Alert severity="error" title={t_i18n('The merge failed')} description={task.error} />}
        {task.error && task.merged && (
          <Alert
            severity="warning"
            title={t_i18n('The merge is done, but some inferences could not be created')}
            description={task.error}
            action={(
              <Button variant="secondary" size="small" onClick={openSurvivor}>
                {t_i18n('Open it')}
              </Button>
            )}
          />
        )}
        {!task.error && task.lost && (
          <Alert
            severity="warning"
            title={t_i18n('The progress of the merge can\'t be followed here')}
            description={t_i18n('It may still run in the background: the background tasks list shows how it ends.')}
          />
        )}
        {!task.error && !task.lost && (
          <Alert
            severity="info"
            title={t_i18n('The merge runs in the background. You can close this panel: it goes on.')}
            description={(
              <span>
                {t_i18n('The background task has been executed. You can monitor it on')}{' '}
                <Link to="/dashboard/data/processing/tasks">{t_i18n('the dedicated page')}</Link>
                .
              </span>
            )}
          />
        )}
        <FormButtonContainer>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Close')}</Button>
        </FormButtonContainer>
      </div>
    );
  }

  if (step === 1) {
    const mergedAliases = Array.from(new Set([
      ...(survivor.aliases ?? survivor.x_opencti_aliases ?? []),
      ...(absorbed.aliases ?? absorbed.x_opencti_aliases ?? []),
      ...(absorbed.name !== survivor.name ? [absorbed.name] : []),
    ].filter((value): value is string => Boolean(value))));
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        <StepHeader step={1} absorbed={absorbed} survivor={survivor} />
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <Text variant="content-base-bold" as="h3">{t_i18n('Selected entities')}</Text>
          <RadioGroup
            aria-label={t_i18n('Entity to keep')}
            value={survivor.id}
            onValueChange={setSurvivorId}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {entities.map((entity) => {
                const desc = entity.description || entity.x_opencti_description || '';
                const entityTypeLabel = t_i18n(`entity_${entity.entity_type}`);
                return (
                  <Paper
                    key={entity.id}
                    elevation={2}
                    padding={16}
                    style={{ display: 'flex', alignItems: 'center', gap: 12, justifyContent: 'space-between' }}
                  >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0, flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <Tag label={entityTypeLabel} />
                        <Text variant="content-base-bold">{entity.name}</Text>
                      </div>
                      {desc && <Text variant="content-caption">{truncate(desc, 80)}</Text>}
                      {(entity.createdBy?.name || (entity.objectMarking && entity.objectMarking.length > 0)) && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginTop: 2 }}>
                          {entity.createdBy?.name && <Text variant="content-caption">{entity.createdBy.name}</Text>}
                          {entity.objectMarking && entity.objectMarking.length > 0 && (
                            <ItemMarkings markingDefinitions={entity.objectMarking} limit={2} />
                          )}
                        </div>
                      )}
                    </div>
                    <Radio value={entity.id} aria-label={`${entityTypeLabel} ${entity.name}`} />
                  </Paper>
                );
              })}
            </div>
          </RadioGroup>
        </div>
        <Alert
          severity="info"
          title={t_i18n('Different types')}
          description={t_i18n('The kept entity\'s type wins: the result will be a {target}. Later imports of the {source} will go to this {target}.', {
            values: { target: targetLabel, source: sourceLabel },
          })}
        />
        <Paper elevation={2} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <Text variant="content-base-bold" as="h3">{t_i18n('Merged entity')}</Text>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
            <Text variant="content-compact">{t_i18n('Name')}</Text>
            <Text variant="content-compact">{survivor.name}</Text>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
            <Text variant="content-compact">{t_i18n('Type')}</Text>
            <Tag label={targetLabel} />
          </div>
          {mergedAliases.length > 0 && (
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
              <Text variant="content-compact">{t_i18n('Aliases')}</Text>
              <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                {mergedAliases.map((alias) => <Chip key={alias} size="sm" label={alias} />)}
              </div>
            </div>
          )}
          {survivor.createdBy?.name && (
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
              <Text variant="content-compact">{t_i18n('Author')}</Text>
              <Text variant="content-compact">{survivor.createdBy.name}</Text>
            </div>
          )}
        </Paper>
        <FormButtonContainer>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
          <Button onClick={() => setStep(2)}>{t_i18n('Review changes')}</Button>
        </FormButtonContainer>
      </div>
    );
  }

  const combinedCount = preview ? preview.relationGroups.reduce((total, group) => total + group.combined, 0) : 0;
  const higherMarkings = preview ? raisedMarkings(preview.fields) : [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <StepHeader step={2} absorbed={absorbed} survivor={survivor} />
      {loading && <Loader variant={LoaderVariant.inElement} />}
      {block && (
        <MergeBlockAlert
          block={block}
          onRetry={() => setPreviewAttempt((attempt) => attempt + 1)}
        />
      )}
      {preview && (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 12 }}>
            <Paper elevation={2} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text variant="content-caption">{t_i18n('Fields')}</Text>
              <Text variant="content-compact-bold">{fieldsSummary(preview.fields, t_i18n)}</Text>
            </Paper>
            <Paper elevation={2} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text variant="content-caption">{t_i18n('Relations')}</Text>
              <Text variant="content-compact-bold">{relationsSummary(preview.relationsSummary, t_i18n, combinedCount)}</Text>
            </Paper>
            <Paper elevation={2} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text variant="content-caption">{t_i18n('Other content moving to the {type}', { values: { type: targetLabel } })}</Text>
              <Text variant="content-compact-bold">
                {t_i18n('{count} items', { values: { count: contentTotal(preview.content) } })}
              </Text>
              <Text variant="content-caption">{contentSummary(preview.content, t_i18n)}</Text>
            </Paper>
          </div>
          <TypeChangePreviewDetails
            preview={preview}
            mode="merge"
            relationsAction={(
              <TypeChangePreviewRelations
                entityId={absorbed.id}
                excludedId={survivor.id}
                groups={preview.relationGroups}
              />
            )}
          />
          {higherMarkings.length > 0 && (
            <Alert
              severity="warning"
              title={t_i18n('The kept entity will get a higher marking ({marking}). Users who can see it today may lose access to it.', {
                values: { marking: higherMarkings.join(', ') },
              })}
            />
          )}
        </>
      )}
      <FormButtonContainer>
        <Button variant="secondary" onClick={onBack ?? (() => setStep(1))}>{t_i18n('Back')}</Button>
        <Button onClick={handleConfirmMerge} disabled={!preview || !!block || merging}>
          {t_i18n('Merge')}
        </Button>
      </FormButtonContainer>
    </div>
  );
};

interface StixDomainObjectsCrossTypeMergeDrawerProps {
  open: boolean;
  onClose: () => void;
  entities: ReadonlyArray<CrossTypeMergeEntity>;
  initialSurvivorId?: string;
  initialStep?: 1 | 2;
  // The drawer closes with the merge done or still running: the absorbed entity is no longer one to select
  onCompleted?: () => void;
  // Where "Back" goes from the review when the drawer opened on it: the survivor choice by default
  onBack?: () => void;
}

const StixDomainObjectsCrossTypeMergeDrawer = ({
  open,
  onClose,
  entities,
  initialSurvivorId,
  initialStep = 1,
  onCompleted,
  onBack,
}: StixDomainObjectsCrossTypeMergeDrawerProps) => {
  const { t_i18n } = useFormatter();
  const [drawerStep, setDrawerStep] = useState<DrawerStep>(initialStep);
  // Read when closing: the follow-up of the task closes the drawer from a callback created at an earlier step
  const currentStep = useRef<DrawerStep>(initialStep);
  const handleStepChange = useCallback((step: DrawerStep) => {
    currentStep.current = step;
    setDrawerStep(step);
  }, []);
  const handleClose = () => {
    if (currentStep.current === 'task') onCompleted?.();
    onClose();
  };
  return (
    <Drawer
      title={t_i18n('Merge entities')}
      open={open}
      onClose={handleClose}
      size={drawerStep === 2 ? 'large' : 'medium'}
      onExited={() => setDrawerStep(initialStep)}
    >
      {open ? (
        <React.Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
          <CrossTypeMergeContent
            entities={entities}
            initialSurvivorId={initialSurvivorId}
            initialStep={initialStep}
            onClose={handleClose}
            onStepChange={handleStepChange}
            onBack={onBack}
          />
        </React.Suspense>
      ) : <div />}
    </Drawer>
  );
};

export default StixDomainObjectsCrossTypeMergeDrawer;
