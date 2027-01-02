import React from 'react';
import { Stack } from '@mui/material';
import { Spinner, Text } from '@filigran/design-system';
import Tag from '@common/tag/Tag';
import { useFormatter } from '../../../components/i18n';
import { huntResultOf, huntStatusLabel, huntStatusSeverity, type HuntStatusValue } from './huntUtils';

interface HuntResultCellProps {
  status: HuntStatusValue;
  matchedCount?: number | null;
  hostsCount?: number | null;
}

// One column says how the hunt went, quietly. Completed is the normal case and says nothing more than its result;
// only a match draws the eye, and a failed search is never read as "nothing seen".
const HuntResultCell = ({ status, matchedCount, hostsCount }: HuntResultCellProps) => {
  const { t_i18n } = useFormatter();
  const result = huntResultOf(status, matchedCount);
  if (status === 'running') {
    return (
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <Spinner size="sm" />
        <Text variant="content-compact" className="text-default-secondary">{t_i18n('Searching…')}</Text>
      </Stack>
    );
  }
  if (status === 'failed' || status === 'to_approve' || status === 'preparing' || (status === 'cancelled' && result !== 'seen')) {
    return <Tag label={t_i18n(huntStatusLabel(status))} severity={huntStatusSeverity(status)} />;
  }
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
      {result === 'seen' ? (
        <>
          <span className="bg-feedback-warning-primary" style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', flexShrink: 0 }} aria-hidden />
          <Text variant="content-compact">
            {`${t_i18n('Seen')} · ${t_i18n('{count, plural, one {# host} other {# hosts}}', { values: { count: hostsCount ?? 0 } })}`}
          </Text>
        </>
      ) : <Text variant="content-compact" className="text-default-secondary">{t_i18n('Nothing seen')}</Text>}
      {(status === 'partial' || status === 'cancelled') && <Tag label={t_i18n(huntStatusLabel(status))} severity={huntStatusSeverity(status)} />}
    </Stack>
  );
};

export default HuntResultCell;
