import React, { FunctionComponent } from 'react';
import { DownloadOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import { Alert, ProgressBar, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import { APP_BASE_PATH } from '../../../../../relay/environment';
import ConfigPresetResultGroups, { countDone, resultLevelOf, sumCounts, useResultLabel } from './ConfigPresetResultGroups';
import ConfigPresetImportBusyPanel from './ConfigPresetImportBusyPanel';
import ConfigPresetImportUpload, { getConfigPresetImportFileName } from './ConfigPresetImportUpload';
import ConfigPresetResultLine, { CODE_UNCHANGED } from './ConfigPresetResultLine';
import type { ConfigPresetImportSession } from './ConfigPresetImportWizard';

interface ConfigPresetImportProgressProps {
  session: ConfigPresetImportSession | null;
}

type TypeCounts = ConfigPresetImportSession['type_counts'][number];
type Problem = ConfigPresetImportSession['problems'][number];

// The first problems of a run are listed, the rest is in the report: a bundle where every item fails stays as light as one where none does
export const ProblemsList: FunctionComponent<{ problems: ReadonlyArray<Problem>; problemsCount: number; hasReport: boolean }> = ({ problems, problemsCount, hasReport }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const resultLabel = useResultLabel();
  if (problems.length === 0) {
    return null;
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1) }}>
      <Text variant="title-sm">{t_i18n('Items to check ({count})', { values: { count: problemsCount } })}</Text>
      {problems.map((problem) => (
        <ConfigPresetResultLine
          key={`${problem.type}/${problem.key}`}
          label={`${t_i18n(problem.type_label)}: ${resultLabel(problem)}`}
          status={problem.status}
          reason={problem.reason}
          code={problem.code}
        />
      ))}
      {problemsCount > problems.length && (
        <Text variant="content-base">
          {hasReport
            ? t_i18n('The first {shown} of {count} are listed. The report holds the complete list.', { values: { shown: problems.length, count: problemsCount } })
            : t_i18n('The first {shown} of {count} are listed.', { values: { shown: problems.length, count: problemsCount } })}
        </Text>
      )}
    </div>
  );
};

// The items that need a look: what failed, or was skipped for a reason. What the platform had as it is does not.
export const countProblems = (typeCounts: ReadonlyArray<TypeCounts>) => {
  const { skipped, failed } = sumCounts(typeCounts);
  return skipped + failed;
};

// The import of the user runs: how far it is, the last items processed and the problems so far, from the session.
// The field of the bundle stays on top, disabled: the progress is where the upload was.
export const ConfigPresetImportProgress: FunctionComponent<ConfigPresetImportProgressProps> = ({ session }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const resultLabel = useResultLabel();
  const processed = session?.processed ?? 0;
  const total = session?.total ?? 0;
  const percent = total > 0 ? Math.min(100, Math.floor((processed / total) * 100)) : 0;
  return (
    <ConfigPresetImportUpload onUploaded={() => undefined} busyFileName={session ? getConfigPresetImportFileName(session.file_id) : null}>
      <ConfigPresetImportBusyPanel title={t_i18n('Applying your configuration')}>
        <ProgressBar aria-label={t_i18n('Import progress')} value={percent} size="lg" />
        {total > 0 && (
          <Text variant="content-base">{t_i18n('{percent}% ({processed} of {total} items processed)', { values: { percent, processed, total } })}</Text>
        )}
      </ConfigPresetImportBusyPanel>
      <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5) }}>
        <ProblemsList problems={session?.problems ?? []} problemsCount={countProblems(session?.type_counts ?? [])} hasReport={false} />
        {(session?.recent ?? []).map((result) => (
          <ConfigPresetResultLine key={`${result.type}/${result.key}`} label={resultLabel(result)} status={result.status} reason={result.reason} code={result.code} />
        ))}
      </div>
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
