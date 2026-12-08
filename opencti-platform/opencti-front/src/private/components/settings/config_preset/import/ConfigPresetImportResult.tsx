import React, { FunctionComponent, useId, useState } from 'react';
import { DownloadOutlined, ExpandLessOutlined, ExpandMoreOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import { Alert, Chip, ProgressBar, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import { APP_BASE_PATH } from '../../../../../relay/environment';
import ConfigPresetResultGroups, { countDone, resultLevelOf, sumCounts, useResultLabel } from './ConfigPresetResultGroups';
import ConfigPresetImportBusyPanel from './ConfigPresetImportBusyPanel';
import ConfigPresetImportUpload, { getConfigPresetImportFileName } from './ConfigPresetImportUpload';
import ConfigPresetResultLine, { CODE_UNCHANGED, translateReasons } from './ConfigPresetResultLine';
import { isConfigPresetRowToggleClick } from '../configPresetRowToggle';
import type { ConfigPresetImportSession } from './ConfigPresetImportWizard';

interface ConfigPresetImportProgressProps {
  session: ConfigPresetImportSession | null;
}

type TypeCounts = ConfigPresetImportSession['type_counts'][number];
type ProcessedItem = ConfigPresetImportSession['problems'][number];

const DETAILS_MAX_HEIGHT = 320;

// An item processed by the import: its name, its type and the reason below it, its status on the right
const ProcessedItemLine: FunctionComponent<{ item: ProcessedItem }> = ({ item }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const resultLabel = useResultLabel();
  const detail = [t_i18n(item.type_label), item.reason ? translateReasons(t_i18n, item.reason) : undefined].filter(Boolean).join(' · ');
  return (
    <div data-testid="config-preset-processed-item" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: theme.spacing(2) }}>
      <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
        <Text variant="content-base">{resultLabel(item)}</Text>
        <Text variant="content-compact" style={{ color: theme.palette.text.secondary }}>{detail}</Text>
      </div>
      <ConfigPresetResultLine status={item.status} code={item.code} withoutReason />
    </div>
  );
};

interface ProgressDetailsProps {
  problems: ReadonlyArray<ProcessedItem>;
  problemsCount: number;
  recent: ReadonlyArray<ProcessedItem>;
}

// What the running import did so far, closed by default: the first items to check, then the last items processed
const ProgressDetails: FunctionComponent<ProgressDetailsProps> = ({ problems, problemsCount, recent }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [isOpen, setOpen] = useState(false);
  const contentId = useId();
  if (problems.length === 0 && recent.length === 0) {
    return null;
  }
  const label = t_i18n('Details');
  return (
    <div>
      <div
        data-testid="config-preset-progress-details"
        role="presentation"
        style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: theme.spacing(1), cursor: 'pointer' }}
        onClick={(event) => {
          if (isConfigPresetRowToggleClick(event)) {
            setOpen((current) => !current);
          }
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
          <Text variant="title-sm">{label}</Text>
          {problemsCount > 0 && <Chip severity="medium" label={t_i18n('{count} to check', { values: { count: problemsCount } })} />}
        </div>
        <IconButton
          aria-label={isOpen ? t_i18n('Collapse details') : t_i18n('Expand details')}
          aria-expanded={isOpen}
          aria-controls={contentId}
          onClick={() => setOpen((current) => !current)}
        >
          {isOpen ? <ExpandLessOutlined /> : <ExpandMoreOutlined />}
        </IconButton>
      </div>
      {isOpen && (
        <div
          id={contentId}
          style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5), maxHeight: DETAILS_MAX_HEIGHT, overflowY: 'auto', paddingTop: theme.spacing(1) }}
        >
          {problems.length > 0 && (
            <>
              <Text variant="content-base-medium">{t_i18n('Items to check ({count})', { values: { count: problemsCount } })}</Text>
              {problems.map((problem) => <ProcessedItemLine key={`problem-${problem.type}/${problem.key}`} item={problem} />)}
              {problemsCount > problems.length && (
                <Text variant="content-compact" style={{ color: theme.palette.text.secondary }}>
                  {t_i18n('The first {shown} of {count} are listed.', { values: { shown: problems.length, count: problemsCount } })}
                </Text>
              )}
            </>
          )}
          {recent.length > 0 && (
            <>
              <Text variant="content-base-medium">{t_i18n('Last items processed')}</Text>
              {recent.map((result) => <ProcessedItemLine key={`recent-${result.type}/${result.key}`} item={result} />)}
            </>
          )}
        </div>
      )}
    </div>
  );
};

// The items that need a look: what failed, or was skipped for a reason. What the platform had as it is does not.
export const countProblems = (typeCounts: ReadonlyArray<TypeCounts>) => {
  const { skipped, failed } = sumCounts(typeCounts);
  return skipped + failed;
};

// The overall percentage: whole numbers, one decimal below 1% (0.3% and not 0%) as long as something was processed
export const formatImportPercent = (processed: number, total: number): number => {
  if (total <= 0) {
    return 0;
  }
  const raw = Math.min(100, (processed / total) * 100);
  if (raw > 0 && raw < 1) {
    return Math.max(0.1, Math.round(raw * 10) / 10);
  }
  return Math.floor(raw);
};

// The family being imported: the families run one after the other, so it is the one of the last item processed.
// Null when the session has no totals (an import started before they were kept) or nothing was processed yet.
const currentFamilyProgress = (session: ConfigPresetImportSession | null) => {
  const last = session?.recent[session.recent.length - 1];
  const total = session?.type_totals?.find(({ type }) => type === last?.type)?.total ?? 0;
  if (!session || !last || total <= 0) {
    return null;
  }
  const counts = session.type_counts.find(({ type }) => type === last.type);
  const processed = counts ? counts.created + counts.overwritten + counts.unchanged + counts.skipped + counts.failed : 0;
  return { label: last.type_label, processed, total };
};

// The import of the user runs: how far it is, the last items processed and the problems so far, from the session.
// The field of the bundle stays on top, disabled: the progress is where the upload was.
export const ConfigPresetImportProgress: FunctionComponent<ConfigPresetImportProgressProps> = ({ session }) => {
  const { t_i18n } = useFormatter();
  const processed = session?.processed ?? 0;
  const total = session?.total ?? 0;
  const percent = formatImportPercent(processed, total);
  const family = currentFamilyProgress(session);
  return (
    <ConfigPresetImportUpload onUploaded={() => undefined} busyFileName={session ? getConfigPresetImportFileName(session.file_id) : null}>
      <ConfigPresetImportBusyPanel title={t_i18n('Applying your configuration')}>
        <ProgressBar aria-label={t_i18n('Import progress')} value={percent} size="lg" />
        {total > 0 && (
          <Text variant="content-base">{t_i18n('{percent}% ({processed} of {total} items processed)', { values: { percent, processed, total } })}</Text>
        )}
        {family && (
          <>
            <Text variant="content-base">{t_i18n('{family} · {processed} of {total}', { values: { family: t_i18n(family.label), processed: family.processed, total: family.total } })}</Text>
            <ProgressBar aria-label={t_i18n('Family progress')} value={Math.round((family.processed / family.total) * 100)} />
          </>
        )}
      </ConfigPresetImportBusyPanel>
      <ProgressDetails problems={session?.problems ?? []} problemsCount={countProblems(session?.type_counts ?? [])} recent={session?.recent ?? []} />
    </ConfigPresetImportUpload>
  );
};

interface ConfigPresetImportResultProps {
  session: ConfigPresetImportSession;
  // Clears the session and closes the wizard
  onClose: () => void;
}

interface ConfigPresetImportCounts {
  readonly created: number;
  readonly overwritten: number;
  readonly skipped: number;
  readonly failed: number;
}

// The items the platform already had as they are are counted apart: the backend counts them as skipped, which reads as if they were ignored.
// Shared by the result of the wizard and the one of a partial import
export const toConfigPresetSummaryCounts = (
  counts: ConfigPresetImportCounts | null | undefined,
  results: ReadonlyArray<{ readonly status: string; readonly code?: string | null }>,
) => {
  if (!counts) {
    return null;
  }
  const unchanged = Math.min(counts.skipped, results.filter((result) => result.status === 'SKIPPED' && result.code === CODE_UNCHANGED).length);
  return { ...counts, skipped: counts.skipped - unchanged, unchanged };
};

// The types whose items the import creates stopped: a connector or a feed starts only when the user starts it
const STOPPED_WHEN_CREATED_TYPES = ['connectors', 'rssFeeds', 'csvFeeds', 'jsonFeeds', 'taxiiFeeds'];

// What the whole import did, in a box whose color is the status of the import: the count of the headers, for all the groups
const ConfigPresetImportSummary: FunctionComponent<{ typeCounts: ReadonlyArray<TypeCounts> }> = ({ typeCounts }) => {
  const { t_i18n } = useFormatter();
  const total = sumCounts(typeCounts);
  const { done, total: count } = countDone(total);
  const groups = new Set(typeCounts.map((counts) => counts.group.key)).size;
  return (
    <Alert
      severity={resultLevelOf(total)}
      elevation={1}
      title={t_i18n('{done} of {count, plural, one {# item} other {# items}} imported or already up to date, in {groups, plural, one {# group} other {# groups}}', { values: { done, count, groups } })}
      description={t_i18n('{created} created, {overwritten} overwritten, {unchanged} up to date, {skipped} skipped, {failed} failed', { values: total })}
    />
  );
};

// The result of the last import: the groups of the selection with their status, closed, what needs a look inside them, and the report to
// download for the rest. The items that went well are not listed: tens of thousands of lines of "created" tell nothing, and the report holds them.
export const ConfigPresetImportResult: FunctionComponent<ConfigPresetImportResultProps> = ({ session, onClose }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const hasStoppedItems = session.type_counts.some((counts) => STOPPED_WHEN_CREATED_TYPES.includes(counts.type) && counts.created > 0);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5) }}>
      <Text variant="title-sm">{t_i18n('Import finished')}</Text>
      <Text variant="content-base">{t_i18n('Here is what was imported and what needs your attention. The items you did not select were not imported.')}</Text>
      <ConfigPresetResultGroups typeCounts={session.type_counts} problems={session.problems} hasReport={!!session.report_id} />
      <ConfigPresetImportSummary typeCounts={session.type_counts} />
      {hasStoppedItems && (
        <Alert
          severity="warning"
          elevation={1}
          title={t_i18n('The connectors and feeds created are stopped')}
          description={t_i18n('Check their configuration, then start them.')}
        />
      )}
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: theme.spacing(1) }}>
        {session.report_id && (
          <Button
            variant="secondary"
            component="a"
            href={`${APP_BASE_PATH}/storage/get/${encodeURIComponent(session.report_id)}`}
            startIcon={<DownloadOutlined />}
          >
            {t_i18n('Download report')}
          </Button>
        )}
        <Button onClick={onClose}>{t_i18n('Close')}</Button>
      </div>
    </div>
  );
};
