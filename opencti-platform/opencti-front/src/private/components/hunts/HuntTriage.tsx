import React, { useState } from 'react';
import { useSearchParams } from 'react-router';
import { Box, Stack, useMediaQuery } from '@mui/material';
import { Text } from '@filigran/design-system';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../components/i18n';
import HuntDisclosure from './HuntDisclosure';
import HuntItemDetails from './HuntItemDetails';
import type { HuntExecutionRetention, HuntItemView } from './huntUtils';
import { huntItemGroups, huntItemVerdictOf, huntOutcomeLabel, huntVerdictLabel, shortenValue } from './huntUtils';

const LINE = '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)';
// Below this, the list and the details do not fit side by side: the details open over the list.
const SIDE_BY_SIDE = '(min-width: 1000px)';

const dotClass = (item: HuntItemView) => {
  const verdict = huntItemVerdictOf(item.outcome, item.verdict);
  if (verdict === 'malicious') return 'bg-feedback-error-primary';
  if (verdict === 'benign') return 'bg-feedback-success-primary';
  return verdict === 'to_review' ? 'bg-feedback-warning-primary' : null;
};

interface HuntRowProps {
  item: HuntItemView;
  selected: boolean;
  onSelect: () => void;
}

const HuntRow = ({ item, selected, onSelect }: HuntRowProps) => {
  const { t_i18n, rd, nsdt } = useFormatter();
  const verdict = huntItemVerdictOf(item.outcome, item.verdict);
  const dot = dotClass(item);
  const seen = item.outcome === 'seen';
  let note = '';
  if (seen && verdict && verdict !== 'to_review') {
    note = t_i18n(huntVerdictLabel(verdict));
  } else if (seen) {
    note = [t_i18n('{count, plural, one {# host} other {# hosts}}', { values: { count: item.hosts_count } }), item.last_seen ? rd(item.last_seen) : null].filter(Boolean).join(' · ');
  } else if (item.outcome !== 'not_seen' && item.outcome !== 'pending') {
    note = t_i18n(huntOutcomeLabel(item.outcome));
  }
  return (
    <Box
      component="button"
      type="button"
      aria-pressed={selected}
      onClick={onSelect}
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: 1.5,
        width: '100%',
        minHeight: 40,
        px: 1,
        border: 0,
        borderRadius: '4px',
        background: selected ? 'var(--bg-elevation-default-layer-2)' : 'none',
        color: 'inherit',
        textAlign: 'left',
        cursor: 'pointer',
        '&:hover': { background: 'var(--bg-elevation-default-layer-2)' },
      }}
    >
      <span
        aria-hidden
        className={dot ?? undefined}
        style={{ width: 8, height: 8, borderRadius: '50%', flexShrink: 0, ...(dot ? {} : { border: '1px solid currentColor', opacity: 0.4 }) }}
      />
      <Text variant="content-compact" as="span" className="min-w-0 flex-1 truncate" title={item.value}>{shortenValue(item.value, 40)}</Text>
      {note && (
        <Text variant="content-caption" as="span" className="shrink-0 text-default-secondary" title={seen && item.last_seen ? nsdt(item.last_seen) : undefined}>{note}</Text>
      )}
    </Box>
  );
};

interface HuntTriageProps {
  runId: string;
  executions: ReadonlyArray<HuntExecutionRetention>;
  items: ReadonlyArray<HuntItemView>;
}

// The one job of the page: decide what each seen item means. The list says what is left, the panel shows the proof.
const HuntTriage = ({ runId, executions, items }: HuntTriageProps) => {
  const { t_i18n } = useFormatter();
  const sideBySide = useMediaQuery(SIDE_BY_SIDE, { noSsr: true });
  const [searchParams] = useSearchParams();
  // Opened from an indicator or an observable: its own result comes first.
  const [chosenId, setChosenId] = useState<string | null>(() => {
    const entityId = searchParams.get('entity');
    return items.find((item) => item.sources.some((source) => source.entity_id === entityId))?.id ?? null;
  });
  const groups = huntItemGroups(items);
  // Side by side, the first item to look at is already open.
  const selected = items.find((item) => item.id === chosenId)
    ?? (sideBySide ? groups.toReview[0] ?? groups.reviewed[0] ?? groups.unanswered[0] : undefined);

  // Judging one opens the next one to judge, in the order of the list. The last one stays open.
  const openNext = () => {
    const index = groups.toReview.findIndex((item) => item.id === selected?.id);
    if (index === -1) return;
    const next = groups.toReview[index + 1] ?? groups.toReview[index - 1] ?? selected;
    setChosenId(next?.id ?? null);
  };

  const rows = (group: ReadonlyArray<HuntItemView>) => group.map((item) => (
    <HuntRow key={item.id} item={item} selected={item.id === selected?.id} onSelect={() => setChosenId(item.id)} />
  ));
  const details = selected && (
    <HuntItemDetails runId={runId} item={selected} executions={executions} onJudged={openNext} />
  );
  const visibleGroups = [
    { label: 'To review', group: groups.toReview },
    { label: 'Reviewed', group: groups.reviewed },
    { label: 'No clear answer', group: groups.unanswered },
    { label: 'Searching', group: groups.pending },
  ].filter(({ group }) => group.length > 0);

  return (
    <>
      <Box sx={{ display: 'grid', gridTemplateColumns: sideBySide && selected ? 'minmax(0, 5fr) minmax(0, 6fr)' : 'minmax(0, 1fr)', borderTop: LINE }}>
        <Stack component="section" aria-label={t_i18n('Results')} spacing={2} sx={{ py: 2, pr: sideBySide && selected ? 2 : 0 }}>
          {visibleGroups.map(({ label, group }) => (
            <Box key={label}>
              <Text variant="content-compact" as="h2" className="mb-1 px-2 text-default-secondary">{`${t_i18n(label)} ${group.length}`}</Text>
              {rows(group)}
            </Box>
          ))}
          {groups.notSeen.length > 0 && (
            <HuntDisclosure title={`${t_i18n('Not seen')} ${groups.notSeen.length}`}>{rows(groups.notSeen)}</HuntDisclosure>
          )}
        </Stack>
        {sideBySide && details && (
          <Box component="section" aria-label={t_i18n('Details')} sx={{ borderLeft: LINE, minWidth: 0 }}>
            <Box sx={{ position: 'sticky', top: 64, maxHeight: 'calc(100vh - 64px)', overflowY: 'auto', py: 2.5, pl: 3, pr: 1 }}>{details}</Box>
          </Box>
        )}
      </Box>
      {!sideBySide && (
        <Drawer open={!!selected} onClose={() => setChosenId(null)} title={t_i18n('Details')} size="medium">
          <>{details}</>
        </Drawer>
      )}
    </>
  );
};

export default HuntTriage;
