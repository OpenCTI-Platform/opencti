import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { commitLocalUpdate } from 'relay-runtime';
import { Link, useNavigate } from 'react-router';
import { Alert, Paper, ProgressBar, Select, SelectContent, SelectHelperText, SelectItem, SelectLabel, SelectTrigger, SelectValue, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Drawer from '../../drawer/Drawer';
import FormButtonContainer from '../../../../../components/common/form/FormButtonContainer';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import { useFormatter } from '../../../../../components/i18n';
import { environment, fetchQuery, MESSAGING$ } from '../../../../../relay/environment';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { resolveLink } from '../../../../../utils/Entity';
import TypeChangePreviewDetails from './TypeChangePreviewDetails';
import TypeChangePreviewRelations from './TypeChangePreviewRelations';
import StixDomainObjectsCrossTypeMergeDrawer, { type CrossTypeMergeEntity } from './StixDomainObjectsCrossTypeMergeDrawer';
import { contentSummary, fieldsSummary, readTypeChangeBlock, relationsSummary, type TypeChangeBlock } from './typeChangePreviewUtils';
import { StixDomainObjectChangeTypeDrawerTargetsQuery } from './__generated__/StixDomainObjectChangeTypeDrawerTargetsQuery.graphql';
import {
  StixDomainObjectChangeTypeDrawerPreviewQuery,
  StixDomainObjectChangeTypeDrawerPreviewQuery$data,
} from './__generated__/StixDomainObjectChangeTypeDrawerPreviewQuery.graphql';
import { StixDomainObjectChangeTypeDrawerMutation } from './__generated__/StixDomainObjectChangeTypeDrawerMutation.graphql';
import { StixDomainObjectChangeTypeDrawerTaskQuery } from './__generated__/StixDomainObjectChangeTypeDrawerTaskQuery.graphql';

// Change the type of an entity into another type of its group (opencti#3571), from the "…" menu of its overview.
// Nothing is written before the user confirms: the drawer shows the preview of what will happen, then the change runs in a
// background task, whose progress is followed here until the entity opens under its new type.

const targetsQuery = graphql`
  query StixDomainObjectChangeTypeDrawerTargetsQuery($entityType: String!) {
    stixDomainObjectChangeTypeTargets(entityType: $entityType)
  }
`;

const previewQuery = graphql`
  query StixDomainObjectChangeTypeDrawerPreviewQuery($id: String!, $newType: String!) {
    stixDomainObjectChangeTypePreview(id: $id, newType: $newType) {
      sourceType
      targetType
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

const changeTypeMutation = graphql`
  mutation StixDomainObjectChangeTypeDrawerMutation($id: ID!, $newType: String!) {
    stixDomainObjectEdit(id: $id) {
      changeType(newType: $newType) {
        id
      }
    }
  }
`;

const taskQuery = graphql`
  query StixDomainObjectChangeTypeDrawerTaskQuery($id: String!) {
    backgroundTask(id: $id) {
      id
      completed
      task_processed_number
      task_expected_number
      # The task manager lists the failure of a change of type on the task's work, not on the task
      ... on ListTask {
        task_resumed_by
      }
      work {
        errors {
          message
        }
      }
    }
  }
`;

const TASK_POLL_INTERVAL = 2000;
// Reads of the task that can fail in a row (network) before the drawer stops following it
const TASK_MAX_READ_FAILURES = 5;
// A preview, or the list of the new types, that takes longer is given up: the user can try again
export const PREVIEW_TIMEOUT = 30000;

type Preview = NonNullable<StixDomainObjectChangeTypeDrawerPreviewQuery$data['stixDomainObjectChangeTypePreview']>;

interface TaskProgress {
  id: string;
  processed: number;
  expected: number;
  // The failure the task manager listed on the task's work
  error?: string;
  // Set when the task can no longer be read (deleted, or the reads keep failing)
  lost?: boolean;
}

interface ChangeTypeEntity {
  id: string;
  entity_type: string;
  name: string;
}

interface BlockAlertProps {
  block: TypeChangeBlock;
  targetType: string;
  onOpen: (id: string) => void;
  onMerge: (id: string, name: string) => void;
  onRetry: () => void;
}

const BlockAlert = ({ block, targetType, onOpen, onMerge, onRetry }: BlockAlertProps) => {
  const { t_i18n } = useFormatter();
  const typeLabel = t_i18n(`entity_${targetType}`);
  switch (block.kind) {
    case 'target_exists':
      return (
        <Alert
          severity="warning"
          title={t_i18n('A {type} named {name} already exists', { values: { type: typeLabel, name: block.existingName } })}
          description={t_i18n('Changing the type would create the same entity twice. Merge this entity into it instead.')}
          action={(
            <div style={{ display: 'flex', gap: 8 }}>
              <Button size="small" onClick={() => onMerge(block.existingId, block.existingName)}>
                {t_i18n('Merge into it instead')}
              </Button>
              <Button variant="secondary" size="small" onClick={() => onOpen(block.existingId)}>
                {t_i18n('Open it')}
              </Button>
            </div>
          )}
        />
      );
    case 'target_confidence':
      return (
        <Alert
          severity="error"
          title={t_i18n('A {type} named {name} already exists', { values: { type: typeLabel, name: block.existingName } })}
          description={t_i18n('Your confidence level is too low to update it. Contact someone with a higher confidence level.')}
        />
      );
    case 'access_required':
    case 'restricted':
      return (
        <Alert
          severity="error"
          title={t_i18n('A restricted entity of this type already exists')}
          description={block.kind === 'access_required'
            ? t_i18n('You can request access to it.')
            : t_i18n('You can\'t change the type of this entity.')}
        />
      );
    case 'confidence':
      return (
        <Alert
          severity="error"
          title={t_i18n('The type of this entity can\'t be changed')}
          description={t_i18n('Your confidence level is too low to update it. Contact someone with a higher confidence level.')}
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
          title={t_i18n('The type of this entity can\'t be changed')}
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
      return <Alert severity="error" title={t_i18n('The type of this entity can\'t be changed')} description={block.message} />;
  }
};

const SummaryRow = ({ label, value }: { label: string; value: string }) => (
  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
    <Text variant="content-compact">{label}</Text>
    <Text variant="content-compact" style={{ textAlign: 'right' }}>{value}</Text>
  </div>
);

interface ChangeTypeContentProps {
  entity: ChangeTypeEntity;
  onClose: () => void;
  onMergeInto: (target: CrossTypeMergeEntity) => void;
  onDetailsChange: (shown: boolean) => void;
}

const ChangeTypeContent = ({ entity, onClose, onMergeInto, onDetailsChange }: ChangeTypeContentProps) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  // The types of its group, loaded in the drawer: a failure or a stalled request offers a retry, never leaves the page
  const [targets, setTargets] = useState<readonly string[] | null>(null);
  const [targetsFailed, setTargetsFailed] = useState(false);
  const [targetsAttempt, setTargetsAttempt] = useState(0);
  const [newType, setNewType] = useState<string>('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [block, setBlock] = useState<TypeChangeBlock | null>(null);
  const [loading, setLoading] = useState(false);
  const [showDetails, setShowDetails] = useState(false);
  const [task, setTask] = useState<TaskProgress | null>(null);
  // Increased by a retry: the preview is computed again
  const [previewAttempt, setPreviewAttempt] = useState(0);
  const [commitChangeType, changing] = useApiMutation<StixDomainObjectChangeTypeDrawerMutation>(changeTypeMutation);
  const polling = useRef<ReturnType<typeof setTimeout>>(undefined);
  // Set when the drawer closes: a read of the task still in flight then neither reads it again nor opens the entity
  const closed = useRef(false);

  useEffect(() => {
    let cancelled = false;
    setTargetsFailed(false);
    const settle = (onSettled: () => void) => {
      if (cancelled) return;
      cancelled = true;
      clearTimeout(timeout);
      onSettled();
    };
    const timeout = setTimeout(() => settle(() => setTargetsFailed(true)), PREVIEW_TIMEOUT);
    fetchQuery<StixDomainObjectChangeTypeDrawerTargetsQuery>(targetsQuery, { entityType: entity.entity_type }, { fetchPolicy: 'store-or-network' })
      .toPromise()
      .then((data) => settle(() => {
        const types = data?.stixDomainObjectChangeTypeTargets ?? [];
        setTargets(types);
        if (types.length === 1) setNewType(types[0]);
      }))
      .catch(() => settle(() => setTargetsFailed(true)));
    return () => {
      cancelled = true;
      clearTimeout(timeout);
    };
  }, [entity.entity_type, targetsAttempt]);

  // The preview is computed again for each new type: it also says whether the change is refused
  useEffect(() => {
    if (!newType) return undefined;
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
    const timeout = setTimeout(() => settle(() => setBlock({ kind: 'unavailable' })), PREVIEW_TIMEOUT);
    fetchQuery<StixDomainObjectChangeTypeDrawerPreviewQuery>(previewQuery, { id: entity.id, newType }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => settle(() => setPreview(data?.stixDomainObjectChangeTypePreview ?? null)))
      .catch((error) => settle(() => setBlock(readTypeChangeBlock(error))));
    return () => {
      cancelled = true;
      clearTimeout(timeout);
    };
  }, [entity.id, newType, previewAttempt]);

  useEffect(() => {
    closed.current = false;
    return () => {
      closed.current = true;
      clearTimeout(polling.current);
    };
  }, []);
  useEffect(() => onDetailsChange(showDetails), [showDetails]);

  // The change runs in a background task: its progress is shown until it ends, then the entity opens under its new type
  const followTask = (taskId: string, failedReads = 0) => {
    const stopFollowing = () => setTask((previous) => ({ ...(previous ?? { id: taskId, processed: 0, expected: 0 }), lost: true }));
    fetchQuery<StixDomainObjectChangeTypeDrawerTaskQuery>(taskQuery, { id: taskId }, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => {
        if (closed.current) return;
        const current = data?.backgroundTask;
        // The task was deleted: whether the change happened can't be read here any more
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
        // The work's errors are written before the task completes: a completed task without one changed the entity
        const error = current.work?.errors?.find((e) => e?.message)?.message ?? undefined;
        // A change stopped by a transient error is resumed by a new task, named on this one: followed instead of a failure
        const resumedBy = current.task_resumed_by ?? undefined;
        if (resumedBy) {
          setTask({ id: resumedBy, processed, expected });
          polling.current = setTimeout(() => followTask(resumedBy), TASK_POLL_INTERVAL);
          return;
        }
        if (error) {
          setTask({ id: taskId, processed, expected, error });
          return;
        }
        MESSAGING$.notifySuccess(t_i18n('The type of {name} is now {type}', { values: { name: entity.name, type: t_i18n(`entity_${newType}`) } }));
        // The entity keeps its id with a new GraphQL typename: drop the old record before opening the new type
        commitLocalUpdate(environment, (store) => {
          store.delete(entity.id);
        });
        onClose();
        navigate(`${resolveLink(newType)}/${entity.id}`);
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

  const handleSubmit = () => {
    commitChangeType({
      variables: { id: entity.id, newType },
      onCompleted: (response) => {
        if (closed.current) return;
        const taskId = response.stixDomainObjectEdit?.changeType?.id;
        if (!taskId) return;
        setShowDetails(false);
        setTask({ id: taskId, processed: 0, expected: 0 });
        followTask(taskId);
      },
      onError: (error) => {
        if (closed.current) return;
        setBlock(readTypeChangeBlock(error));
      },
    });
  };

  const sourceLabel = t_i18n(`entity_${entity.entity_type}`);
  const targetLabel = newType ? t_i18n(`entity_${newType}`) : '';

  if (targetsFailed) {
    return (
      <Alert
        severity="error"
        title={t_i18n('The types this entity can change into could not be loaded')}
        action={(
          <Button variant="secondary" size="small" onClick={() => setTargetsAttempt((attempt) => attempt + 1)}>
            {t_i18n('Retry')}
          </Button>
        )}
      />
    );
  }
  if (!targets) {
    return <Loader variant={LoaderVariant.inElement} />;
  }
  if (targets.length === 0) {
    return <Alert severity="info" title={t_i18n('The type of this entity can\'t be changed')} />;
  }

  if (task) {
    const percent = task.expected > 0 ? Math.round((task.processed / task.expected) * 100) : 0;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <Text variant="content-base">
          {t_i18n('Changing {name} from {source} to {target}…', { values: { name: entity.name, source: sourceLabel, target: targetLabel } })}
        </Text>
        <ProgressBar value={percent} aria-label={t_i18n('Progress of the change of type')} tone={task.error ? 'error' : 'default'} />
        {task.expected > 0 && <Text variant="content-caption">{`${task.processed} / ${task.expected}`}</Text>}
        {task.error && <Alert severity="error" title={t_i18n('The change of type failed')} description={task.error} />}
        {!task.error && task.lost && (
          <Alert
            severity="warning"
            title={t_i18n('The progress of the change of type can\'t be followed here')}
            description={t_i18n('It may still run in the background: the background tasks list shows how it ends.')}
          />
        )}
        {!task.error && !task.lost && (
          <Alert
            severity="info"
            title={t_i18n('The change runs in the background. You can close this panel: it goes on.')}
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Tag label={sourceLabel} />
        <Text variant="content-base">{entity.name}</Text>
      </div>
      <Select value={newType} onValueChange={setNewType} required>
        <SelectLabel required>{t_i18n('New type')}</SelectLabel>
        <SelectTrigger className="w-full">
          <SelectValue placeholder={t_i18n('Select a type')} />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n('New type')}>
          {targets.map((type) => (
            <SelectItem key={type} value={type}>{t_i18n(`entity_${type}`)}</SelectItem>
          ))}
        </SelectContent>
        <SelectHelperText>
          {t_i18n('Only types from the same group: {types}', { values: { types: targets.map((type) => t_i18n(`entity_${type}`)).join(', ') } })}
        </SelectHelperText>
      </Select>
      {loading && <Loader variant={LoaderVariant.inElement} />}
      {block && (
        <BlockAlert
          block={block}
          targetType={newType}
          onOpen={(id) => {
            onClose();
            navigate(`${resolveLink(newType)}/${id}`);
          }}
          onMerge={(id, name) => onMergeInto({ id, entity_type: newType, name })}
          onRetry={() => setPreviewAttempt((attempt) => attempt + 1)}
        />
      )}
      {preview && (
        <>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <Text variant="content-base-bold" as="h3">{t_i18n('Changes')}</Text>
            <Paper elevation={2} padding={16} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <SummaryRow label={t_i18n('Fields')} value={fieldsSummary(preview.fields, t_i18n)} />
              <SummaryRow label={t_i18n('Relations')} value={relationsSummary(preview.relationsSummary, t_i18n, preview.relationGroups.reduce((total, group) => total + group.combined, 0))} />
              <SummaryRow label={t_i18n('Other content')} value={contentSummary(preview.content, t_i18n)} />
              <div>
                <Button variant="tertiary" size="small" onClick={() => setShowDetails(!showDetails)}>
                  {showDetails ? t_i18n('Hide details') : t_i18n('Show details')}
                </Button>
              </div>
            </Paper>
          </div>
          {showDetails && (
            <TypeChangePreviewDetails
              preview={preview}
              mode="changeType"
              relationsAction={<TypeChangePreviewRelations entityId={entity.id} groups={preview.relationGroups} />}
            />
          )}
          <Alert
            severity="info"
            title={t_i18n('Later imports of {source} {name} will go to this {target}.', { values: { source: sourceLabel, name: entity.name, target: targetLabel } })}
          />
        </>
      )}
      <FormButtonContainer>
        <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
        <Button onClick={handleSubmit} disabled={!preview || !!block || changing}>
          {t_i18n('Change type')}
        </Button>
      </FormButtonContainer>
    </div>
  );
};

interface StixDomainObjectChangeTypeDrawerProps {
  open: boolean;
  onClose: () => void;
  entity: ChangeTypeEntity;
}

const StixDomainObjectChangeTypeDrawer = ({ open, onClose, entity }: StixDomainObjectChangeTypeDrawerProps) => {
  const { t_i18n } = useFormatter();
  // The detail needs room: the drawer widens while it is shown, as the merge review does
  const [detailsShown, setDetailsShown] = useState(false);
  const [mergeTarget, setMergeTarget] = useState<CrossTypeMergeEntity | null>(null);
  const handleClose = () => {
    setMergeTarget(null);
    onClose();
  };
  if (mergeTarget) {
    return (
      <StixDomainObjectsCrossTypeMergeDrawer
        open={open}
        onClose={handleClose}
        entities={[mergeTarget, entity]}
        initialSurvivorId={mergeTarget.id}
        initialStep={2}
        onBack={() => setMergeTarget(null)}
      />
    );
  }
  return (
    <Drawer title={t_i18n('Change type')} open={open} onClose={handleClose} size={detailsShown ? 'large' : 'medium'} onExited={() => setDetailsShown(false)}>
      {open ? (
        <React.Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
          <ChangeTypeContent entity={entity} onClose={handleClose} onMergeInto={setMergeTarget} onDetailsChange={setDetailsShown} />
        </React.Suspense>
      ) : <div />}
    </Drawer>
  );
};

export default StixDomainObjectChangeTypeDrawer;
