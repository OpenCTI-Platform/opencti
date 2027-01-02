import React, { useState } from 'react';
import { graphql } from 'react-relay';
import { Stack } from '@mui/material';
import { Icon, Text, Textarea } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { huntVerdictLabel, type HuntVerdictValue } from './huntUtils';
import { HuntVerdictFormMutation } from './__generated__/HuntVerdictFormMutation.graphql';

const huntVerdictFormMutation = graphql`
  mutation HuntVerdictFormMutation($id: ID!, $input: HuntVerdictInput!) {
    huntRunVerdict(id: $id, input: $input) {
      id
      hunt_verdict
      items {
        id
        verdict
        verdict_date
        verdict_comment
        verdict_author {
          id
          name
        }
      }
    }
  }
`;

const CHOICES = ['malicious', 'benign', 'inconclusive'] as const;
type Choice = typeof CHOICES[number];

interface HuntVerdictFormProps {
  runId: string;
  item: {
    readonly id: string;
    readonly value: string;
    readonly verdict?: HuntVerdictValue | null;
    readonly verdict_date?: string | null;
    readonly verdict_comment?: string | null;
    readonly verdict_author?: { readonly name: string } | null;
  };
  // Called after a first verdict only: changing one keeps the item open.
  onJudged?: () => void;
}

// The analyst's judgement of one thing that was seen: one click, with a comment if there is something to say.
const HuntVerdictForm = ({ runId, item, onJudged }: HuntVerdictFormProps) => {
  const { t_i18n, fldt } = useFormatter();
  const given = CHOICES.find((choice) => choice === item.verdict) ?? null;
  const [comment, setComment] = useState(item.verdict_comment ?? '');
  const [commit, saving] = useApiMutation<HuntVerdictFormMutation>(huntVerdictFormMutation, undefined, {
    successMessage: t_i18n('Verdict saved'),
  });

  const save = (verdict: Choice) => commit({
    variables: { id: runId, input: { item_id: item.id, verdict, comment: comment.trim() || null } },
    onCompleted: () => {
      if (!given) onJudged?.();
    },
  });

  return (
    <Stack spacing={1.5}>
      <Textarea rows={1} label={t_i18n('Comment (optional)')} value={comment} onChange={(event) => setComment(event.target.value)} />
      <Stack direction="row" spacing={1} useFlexGap role="group" aria-label={t_i18n('Verdict on {value}', { values: { value: item.value } })} sx={{ flexWrap: 'wrap' }}>
        {CHOICES.map((choice) => (
          <Button
            key={choice}
            variant="secondary"
            aria-pressed={choice === given}
            startIcon={choice === given ? <Icon name="check" size={16} /> : undefined}
            onClick={() => save(choice)}
            disabled={saving}
          >
            {t_i18n(huntVerdictLabel(choice))}
          </Button>
        ))}
        {given && comment.trim() !== (item.verdict_comment ?? '') && (
          <Button variant="tertiary" onClick={() => save(given)} disabled={saving}>{t_i18n('Save comment')}</Button>
        )}
      </Stack>
      <Text variant="content-caption" as="p" className="text-default-secondary">
        {given && item.verdict_date
          ? t_i18n('Judged by {name} on {date}', { values: { name: item.verdict_author?.name ?? t_i18n('Unknown user'), date: fldt(item.verdict_date) } })
          : t_i18n('Benign marks the sighting as a false positive. When one object holds several values seen, all of them must be benign.')}
      </Text>
    </Stack>
  );
};

export default HuntVerdictForm;
