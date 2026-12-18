import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Alert, Button, Select, SelectContent, SelectItem, SelectLabel, SelectTrigger, SelectValue, Text } from '@filigran/design-system';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../../components/i18n';
import { commitMutation, defaultCommitMutation, MESSAGING$ } from '../../../../relay/environment';
import { isLabelMergeWarningNeeded } from './labelMergeDrawer.utils';
import type { LabelMergeDrawerPreviewQuery } from './__generated__/LabelMergeDrawerPreviewQuery.graphql';
import type { LabelMergeDrawerMutation } from './__generated__/LabelMergeDrawerMutation.graphql';

const labelMergePreviewQuery = graphql`
  query LabelMergeDrawerPreviewQuery($ids: [ID!]!) {
    labelMergePreview(ids: $ids) {
      relabelledCount
      target {
        entitiesCount
        label {
          id
          value
          color
        }
      }
      sources {
        entitiesCount
        label {
          id
          value
          color
        }
      }
    }
  }
`;

const labelMergeMutation = graphql`
  mutation LabelMergeDrawerMutation($ids: [ID!]!) {
    labelsMerge(ids: $ids) {
      id
    }
  }
`;

// The colour is the label's own data, so it is a style and not a token
const LabelSwatch = ({ color }: { color?: string | null }) => (
  <span
    aria-hidden="true"
    className="inline-block size-3 shrink-0 rounded-full"
    style={{ backgroundColor: color ?? undefined }}
  />
);

interface LabelLineProps {
  value: string;
  color?: string | null;
  entitiesCount: number;
}

const LabelLine = ({ value, color, entitiesCount }: LabelLineProps) => {
  const { t_i18n, n } = useFormatter();
  return (
    <div className="flex items-center gap-3">
      <LabelSwatch color={color} />
      <Text variant="content-compact" className="flex-1 break-all">{value}</Text>
      <Text variant="content-compact">{`${n(entitiesCount)} ${entitiesCount === 1 ? t_i18n('entity') : t_i18n('entities')}`}</Text>
    </div>
  );
};

interface LabelMergeDrawerContentProps {
  labelIds: string[];
  onClose: () => void;
}

const LabelMergeDrawerContent = ({ labelIds, onClose }: LabelMergeDrawerContentProps) => {
  const { t_i18n, n } = useFormatter();
  const [submitting, setSubmitting] = useState(false);
  // Null until the administrator picks one, so the kept label's value stays the default
  const [chosenValue, setChosenValue] = useState<string | null>(null);
  // Read again on each opening, so the counts match the labels as they are now
  const data = useLazyLoadQuery<LabelMergeDrawerPreviewQuery>(
    labelMergePreviewQuery,
    { ids: labelIds },
    { fetchPolicy: 'network-only' },
  );
  const preview = data.labelMergePreview;
  if (!preview) {
    return null;
  }
  const { target, sources, relabelledCount } = preview;
  const mergedValues = [target.label.value, ...sources.map((source) => source.label.value)];
  const displayedValue = chosenValue ?? target.label.value;
  // Every merged value but the displayed one: the kept label keeps them as its other values
  const otherValues = mergedValues.filter((value) => value !== displayedValue);

  const submit = () => {
    setSubmitting(true);
    commitMutation<LabelMergeDrawerMutation>({
      ...defaultCommitMutation,
      mutation: labelMergeMutation,
      variables: { ids: labelIds },
      onCompleted: () => {
        setSubmitting(false);
        MESSAGING$.notifySuccess(t_i18n('The merge runs in the background. Follow it in Data > Processing > Tasks.'));
        onClose();
      },
      onError: () => setSubmitting(false),
    });
  };

  return (
    <div className="flex flex-col gap-4 px-5 pb-5 pt-2.5">
      <Text as="h4" variant="title-xs">{t_i18n('Kept label')}</Text>
      <LabelLine value={target.label.value} color={target.label.color} entitiesCount={target.entitiesCount} />
      <Text as="h4" variant="title-xs">{t_i18n('Merged into it')}</Text>
      {sources.map((source) => (
        <LabelLine
          key={source.label.id}
          value={source.label.value}
          color={source.label.color}
          entitiesCount={source.entitiesCount}
        />
      ))}
      <Select value={displayedValue} onValueChange={setChosenValue}>
        <SelectLabel>{t_i18n('Displayed value')}</SelectLabel>
        <SelectTrigger className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n('Displayed value')}>
          {mergedValues.map((value) => (
            <SelectItem key={value} value={value}>{value}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Text as="h4" variant="title-xs">{t_i18n('Merged label')}</Text>
      <div className="flex items-center gap-3">
        <LabelSwatch color={target.label.color} />
        <Text variant="content-compact" className="flex-1 break-all">{displayedValue}</Text>
      </div>
      <Text variant="content-compact">
        {`${t_i18n('Other values')}: ${otherValues.join(', ')}`}
      </Text>
      {isLabelMergeWarningNeeded(relabelledCount) && (
        <Alert
          severity="warning"
          title={`${n(relabelledCount)} ${t_i18n('entities will be re-labelled. The merge runs in the background, cannot be undone, and the entities show as updated in feeds and TAXII.')}`}
        />
      )}
      <div className="flex justify-end">
        <Button type="button" onClick={submit} disabled={submitting}>
          {t_i18n('Merge')}
        </Button>
      </div>
    </div>
  );
};

interface LabelMergeDrawerProps {
  open: boolean;
  onClose: () => void;
  labelIds: string[];
}

const LabelMergeDrawer = ({ open, onClose, labelIds }: LabelMergeDrawerProps) => {
  const { t_i18n } = useFormatter();
  return (
    <Drawer title={t_i18n('Merge labels')} open={open} onClose={onClose}>
      {open && (
        <Suspense fallback={null}>
          <LabelMergeDrawerContent labelIds={labelIds} onClose={onClose} />
        </Suspense>
      )}
    </Drawer>
  );
};

export default LabelMergeDrawer;
