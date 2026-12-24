import React, { useState } from 'react';
import { graphql } from 'react-relay';
import { Box, Stack } from '@mui/material';
import { Radio, RadioGroup, Text, Textarea } from '@filigran/design-system';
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
}

// The analyst's judgement of one thing that was seen.
const HuntVerdictForm = ({ runId, item }: HuntVerdictFormProps) => {
  const { t_i18n, fldt } = useFormatter();
  const given = CHOICES.find((choice) => choice === item.verdict) ?? null;
  const [verdict, setVerdict] = useState<Choice | null>(given);
  const [comment, setComment] = useState(item.verdict_comment ?? '');
  const [commit, saving] = useApiMutation<HuntVerdictFormMutation>(huntVerdictFormMutation, undefined, {
    successMessage: t_i18n('Verdict saved'),
  });
  const changed = verdict !== given || comment.trim() !== (item.verdict_comment ?? '');

  const save = () => {
    if (!verdict) return;
    commit({ variables: { id: runId, input: { item_id: item.id, verdict, comment: comment.trim() || null } } });
  };

  return (
    <Box>
      <Text variant="content-compact-bold" as="p" className="mb-1">{t_i18n('Verdict')}</Text>
      <Stack spacing={1}>
        <RadioGroup
          orientation="horizontal"
          aria-label={t_i18n('Verdict on {value}', { values: { value: item.value } })}
          value={verdict ?? ''}
          onValueChange={(next) => setVerdict(next as Choice)}
        >
          {CHOICES.map((choice) => <Radio key={choice} value={choice} label={t_i18n(huntVerdictLabel(choice))} />)}
        </RadioGroup>
        <Text variant="content-caption" as="p" className="text-default-secondary">
          {t_i18n('Benign marks the sighting as a false positive. When one object holds several values seen, all of them must be benign.')}
        </Text>
        <Textarea label={t_i18n('Comment (optional)')} value={comment} onChange={(event) => setComment(event.target.value)} />
        <Stack direction="row" spacing={2} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
          <Text variant="content-caption" className="text-default-secondary">
            {given && item.verdict_date
              ? t_i18n('Judged by {name} on {date}', { values: { name: item.verdict_author?.name ?? t_i18n('Unknown user'), date: fldt(item.verdict_date) } })
              : t_i18n('Not judged yet')}
          </Text>
          <Button variant="secondary" size="small" onClick={save} disabled={!verdict || !changed || saving}>{t_i18n('Save verdict')}</Button>
        </Stack>
      </Stack>
    </Box>
  );
};

export default HuntVerdictForm;
