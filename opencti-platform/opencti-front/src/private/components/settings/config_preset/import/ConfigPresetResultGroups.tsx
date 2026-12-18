import React, { FunctionComponent, ReactNode, useId, useState } from 'react';
import { CheckCircleOutlined, ErrorOutlineOutlined, ExpandLessOutlined, ExpandMoreOutlined, WarningAmberOutlined } from '@mui/icons-material';
import { Text } from '@filigran/design-system';
import { SimplePaletteColorOptions, useTheme } from '@mui/material/styles';
import IconButton from '@common/button/IconButton';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import ConfigPresetResultLine, { translateReasons } from './ConfigPresetResultLine';
import { isConfigPresetRowToggleClick } from '../configPresetRowToggle';
import type { ConfigPresetImportSession } from './ConfigPresetImportWizard';

type TypeCounts = ConfigPresetImportSession['type_counts'][number];
type Problem = ConfigPresetImportSession['problems'][number];
type Counts = Pick<TypeCounts, 'created' | 'overwritten' | 'unchanged' | 'skipped' | 'failed'>;

// The status of a group, a type or a whole import: an item failed, else an item was skipped for a reason, else all went well
export type ConfigPresetResultLevel = 'success' | 'warning' | 'error';

export const resultLevelOf = (counts: Counts): ConfigPresetResultLevel => {
  if (counts.failed > 0) {
    return 'error';
  }
  if (counts.skipped > 0) {
    return 'warning';
  }
  return 'success';
};

export const sumCounts = (counts: ReadonlyArray<Counts>): Counts => counts.reduce(
  (total, current) => ({
    created: total.created + current.created,
    overwritten: total.overwritten + current.overwritten,
    unchanged: total.unchanged + current.unchanged,
    skipped: total.skipped + current.skipped,
    failed: total.failed + current.failed,
  }),
  { created: 0, overwritten: 0, unchanged: 0, skipped: 0, failed: 0 },
);

// The items that went well (imported, or already as the bundle says) out of all the items: what a header counts
export const countDone = (counts: Counts) => ({
  done: counts.created + counts.overwritten + counts.unchanged,
  total: counts.created + counts.overwritten + counts.unchanged + counts.skipped + counts.failed,
});

// The name of an item of a result: translated when it is a label of the UI, as it is when it is the name of what was imported
export const useResultLabel = () => {
  const { t_i18n } = useFormatter();
  return (item: { readonly label: string; readonly translatable: boolean }) => (item.translatable ? t_i18n(item.label) : item.label);
};

// What the import did with the items of a type, in words: only what happened
export const useCountsText = () => {
  const { t_i18n } = useFormatter();
  return (counts: Counts) => [
    counts.created > 0 && t_i18n('{count} created', { values: { count: counts.created } }),
    counts.overwritten > 0 && t_i18n('{count} overwritten', { values: { count: counts.overwritten } }),
    counts.unchanged > 0 && t_i18n('{count} up to date', { values: { count: counts.unchanged } }),
    counts.skipped > 0 && t_i18n('{count} skipped', { values: { count: counts.skipped } }),
    counts.failed > 0 && t_i18n('{count} failed', { values: { count: counts.failed } }),
  ].filter(Boolean).join(', ');
};

export const ConfigPresetResultStatusIcon: FunctionComponent<{ level: ConfigPresetResultLevel }> = ({ level }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const colors = { success: theme.palette.success.main, warning: (theme.palette.warning as SimplePaletteColorOptions).main, error: theme.palette.error.main };
  const props = { 'data-testid': `config-preset-result-${level}`, fontSize: 'small', style: { color: colors[level] } } as const;
  if (level === 'error') {
    return <ErrorOutlineOutlined titleAccess={t_i18n('Some items failed')} {...props} />;
  }
  if (level === 'warning') {
    return <WarningAmberOutlined titleAccess={t_i18n('Some items were skipped')} {...props} />;
  }
  return <CheckCircleOutlined titleAccess={t_i18n('Everything went well')} {...props} />;
};

interface ResultGroup {
  readonly key: string;
  readonly label: string;
  readonly types: TypeCounts[];
}

// The types by group, in the order of the selection: a group comes at the place of its first type
const groupTypeCounts = (typeCounts: ReadonlyArray<TypeCounts>): ResultGroup[] => {
  const groups = new Map<string, ResultGroup>();
  [...typeCounts].sort((a, b) => a.type_index - b.type_index).forEach((counts) => {
    const group = groups.get(counts.group.key) ?? { key: counts.group.key, label: counts.group.label, types: [] };
    group.types.push(counts);
    groups.set(counts.group.key, group);
  });
  return [...groups.values()];
};

interface ResultRowProps {
  label: string;
  // Under the label, as the description of a checkbox of the selection
  description?: string;
  level?: ConfigPresetResultLevel;
  // Next to the label: the status of an item
  chip?: ReactNode;
  // The rows below it: the row gets a chevron, and starts closed
  children?: ReactNode;
}

// A row of the result with the typography of the selection (the label and the description of its checkboxes): the status where the
// selection has its checkbox, and a chevron when there is something below it. Closed from the start: the status says whether to open it.
const ResultRow: FunctionComponent<ResultRowProps> = ({ label, description, level, chip, children }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [isOpen, setOpen] = useState(false);
  const contentId = useId();
  return (
    <div>
      <div
        data-testid="config-preset-result-row"
        role="presentation"
        style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: theme.spacing(1), minHeight: 40, cursor: children ? 'pointer' : undefined }}
        onClick={(event) => {
          if (children && isConfigPresetRowToggleClick(event)) {
            setOpen((current) => !current);
          }
        }}
      >
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: theme.spacing(1) }}>
          {level && <ConfigPresetResultStatusIcon level={level} />}
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
              <Text variant="content-base" className="text-input-value">{label}</Text>
              {chip}
            </div>
            {description && <Text variant="content-compact" className="text-input-helper">{description}</Text>}
          </div>
        </div>
        {children && (
          <IconButton
            aria-label={isOpen ? t_i18n('Collapse {name}', { values: { name: label } }) : t_i18n('Expand {name}', { values: { name: label } })}
            aria-expanded={isOpen}
            aria-controls={contentId}
            onClick={() => setOpen((current) => !current)}
          >
            {isOpen ? <ExpandLessOutlined /> : <ExpandMoreOutlined />}
          </IconButton>
        )}
      </div>
      {children && isOpen && (
        <div id={contentId} style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5), padding: theme.spacing(1, 0, 2, 3.5) }}>
          {children}
        </div>
      )}
    </div>
  );
};

interface ResultTypeProps {
  counts: TypeCounts;
  // The problems of the type that the session holds: the first ones of the import, not always all of them
  problems: ReadonlyArray<Problem>;
  hasReport: boolean;
}

// A type of the result: what the import did with its items, and below it the items that need a look. A type where all went well has
// nothing below it: the items that went well are not listed.
const ResultType: FunctionComponent<ResultTypeProps> = ({ counts, problems, hasReport }) => {
  const { t_i18n } = useFormatter();
  const countsText = useCountsText();
  const resultLabel = useResultLabel();
  const problemsCount = counts.skipped + counts.failed;
  const { done, total } = countDone(counts);
  const notListed = () => {
    if (problems.length === 0) {
      // An import started before the problems were kept per type kept the first ones of the whole import only. Without a report (an
      // interrupted import), the type still says why it is orange or red with nothing below it
      return hasReport ? t_i18n('The report lists the items to check.') : t_i18n('Only the first problems of the import are kept.');
    }
    return hasReport
      ? t_i18n('The first {shown} of {count} are listed. The report holds the complete list.', { values: { shown: problems.length, count: problemsCount } })
      : t_i18n('The first {shown} of {count} are listed.', { values: { shown: problems.length, count: problemsCount } });
  };
  const notListedText = problemsCount > problems.length ? notListed() : undefined;
  const hasContent = problems.length > 0 || !!notListedText;
  return (
    <ResultRow label={`${t_i18n(counts.type_label)} (${done}/${total})`} description={countsText(counts)} level={resultLevelOf(counts)}>
      {hasContent && (
        <>
          {problems.map((problem) => (
            <ResultRow
              key={problem.key}
              label={resultLabel(problem)}
              description={problem.reason ? translateReasons(t_i18n, problem.reason) : undefined}
              chip={<ConfigPresetResultLine status={problem.status} code={problem.code} withoutReason />}
            />
          ))}
          {notListedText && <Text variant="content-compact" className="text-input-helper">{notListedText}</Text>}
        </>
      )}
    </ResultRow>
  );
};

interface ConfigPresetResultGroupsProps {
  typeCounts: ReadonlyArray<TypeCounts>;
  problems: ReadonlyArray<Problem>;
  hasReport: boolean;
}

// The result of an import grouped like the selection, every group closed: its status and its count say whether to open it.
// A type lists the items that need a look, not the ones that went well: tens of thousands of lines of "created" tell nothing.
const ConfigPresetResultGroups: FunctionComponent<ConfigPresetResultGroupsProps> = ({ typeCounts, problems, hasReport }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  return (
    <div>
      {groupTypeCounts(typeCounts).map((group) => {
        const counts = sumCounts(group.types);
        const { done, total } = countDone(counts);
        return (
          <div key={group.key} style={{ borderBottom: `1px solid ${theme.palette.divider}`, padding: theme.spacing(0.5, 0) }}>
            <ResultRow label={`${t_i18n(group.label)} (${done}/${total})`} level={resultLevelOf(counts)}>
              {group.types.map((type) => (
                <ResultType key={type.type} counts={type} problems={problems.filter((problem) => problem.type === type.type)} hasReport={hasReport} />
              ))}
            </ResultRow>
          </div>
        );
      })}
    </div>
  );
};

export default ConfigPresetResultGroups;
