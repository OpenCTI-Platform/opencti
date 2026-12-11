import React from 'react';
import { Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../Theme';
import { useFormatter } from '../../../i18n';
import { useDataTableContext } from '../../components/DataTableContext';
import { DEFAULT_VIEW_ID } from '../model/dataTableViewState';
import type { ViewChanges } from '../model/dataTableViewChanges';

const NO_CHANGES: ViewChanges = { filters: false, columnsAdded: [], columnsRemoved: [], columnsReordered: false, sort: false, pageSize: false, redirectionMode: false };

/** What saving would change, one line per kind of change. */
const useChangeLines = (changes: ViewChanges) => {
  const { t_i18n } = useFormatter();
  const { columnsCatalog } = useDataTableContext();
  const label = (id: string) => t_i18n(columnsCatalog[id]?.label ?? id);
  const lines: string[] = [];
  if (changes.filters) lines.push(t_i18n('Filters changed'));
  if (changes.columnsAdded.length > 0 || changes.columnsRemoved.length > 0) {
    lines.push([
      t_i18n('Columns'),
      [...changes.columnsAdded.map((id) => `+ ${label(id)}`), ...changes.columnsRemoved.map((id) => `− ${label(id)}`)].join(', '),
    ].join(': '));
  }
  if (changes.columnsReordered) lines.push(t_i18n('Columns reordered'));
  if (changes.sort) lines.push(t_i18n('Sort changed'));
  if (changes.pageSize) lines.push(t_i18n('Rows per page changed'));
  if (changes.redirectionMode) lines.push(t_i18n('Redirection mode changed'));
  return lines;
};

/**
 * In the row of the tabs, while the list has changes not saved in the view that is open: keep them in the view, in a new
 * view, or give them up. The changes are kept by the browser until then.
 */
const DataTableViewBar = () => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { views } = useDataTableContext();
  const changeLines = useChangeLines(views?.changes ?? NO_CHANGES);
  if (!views || !views.isActiveModified) return null;

  const canSave = views.activeViewId !== DEFAULT_VIEW_ID && views.canManage(views.activeView);
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
      <Tooltip>
        <TooltipTrigger asChild>
          <Text variant="content-caption" as="span" style={{ color: theme.palette.text.secondary }}>{t_i18n('Unsaved changes')}</Text>
        </TooltipTrigger>
        <TooltipContent>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            {changeLines.map((line) => <span key={line}>{line}</span>)}
            <span>{t_i18n('Kept in this browser only. Save to find them on all your devices.')}</span>
          </div>
        </TooltipContent>
      </Tooltip>
      <Button variant="tertiary" size="small" onClick={views.resetView}>{t_i18n('Reset')}</Button>
      <Button variant={canSave ? 'secondary' : 'primary'} size="small" disabled={views.isSaving} onClick={views.saveAsNewView}>
        {t_i18n('Save as new view')}
      </Button>
      {canSave && (
        <Button size="small" disabled={views.isSaving} onClick={() => views.saveView()}>{t_i18n('Save')}</Button>
      )}
    </div>
  );
};

export default DataTableViewBar;
