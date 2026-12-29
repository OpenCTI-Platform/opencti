import { Button, Icon } from '@filigran/design-system';
import React, { ReactNode, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import ItemIcon from '../../../components/ItemIcon';
import { fetchQuery, MESSAGING$ } from '../../../relay/environment';
import { useComputeLink } from '../../../utils/hooks/useAppData';
import useGranted, { KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/useGranted';
import { useFormatter } from '../../../components/i18n';
import useNavSearch from '../nav/useNavSearch';
import { isAnId } from '../../../utils/SearchUtils';
import { announceVia } from './visitHistory';
import { bulkValues, isValueList, joinLines } from './bulkValues';
import type { AskAI } from './useAskAI';
import { capitalize, Inferred, Kbd, nodesOf, plural, toRef, useDebounced, useSearchQuery, runMutation, EntityRef, SearchRelation, verb } from './globalSearchKit';
import {
  bookmarkAdd,
  bookmarkDelete,
  bookmarksQuery,
  caseAdd,
  containerObjectAdd,
  enrichMutation,
  labelsQuery,
  pivotQuery,
  relationsQuery,
  reportAdd,
  reportsQuery,
  suggestionsQuery,
  stixQuery,
  workspaceAdd,
} from './globalSearchQueries';
import type { globalSearchQueriesSuggestionsQuery } from './__generated__/globalSearchQueriesSuggestionsQuery.graphql';
import type { globalSearchQueriesPivotQuery } from './__generated__/globalSearchQueriesPivotQuery.graphql';
import type { globalSearchQueriesRelationsQuery } from './__generated__/globalSearchQueriesRelationsQuery.graphql';
import type { globalSearchQueriesLabelsQuery } from './__generated__/globalSearchQueriesLabelsQuery.graphql';
import type { globalSearchQueriesReportsQuery } from './__generated__/globalSearchQueriesReportsQuery.graphql';
import type { globalSearchQueriesBookmarksQuery } from './__generated__/globalSearchQueriesBookmarksQuery.graphql';
import type { globalSearchQueriesReportAddMutation } from './__generated__/globalSearchQueriesReportAddMutation.graphql';
import type { globalSearchQueriesCaseAddMutation } from './__generated__/globalSearchQueriesCaseAddMutation.graphql';
import type { globalSearchQueriesWorkspaceAddMutation } from './__generated__/globalSearchQueriesWorkspaceAddMutation.graphql';
import type { globalSearchQueriesStixQuery } from './__generated__/globalSearchQueriesStixQuery.graphql';

interface Row {
  key: string;
  group: string;
  icon: ReactNode;
  label: string;
  sub?: ReactNode;
  keys?: string[];
  inferred?: boolean;
  /** Opens a level of the palette, also with the right arrow. */
  opens?: boolean;
  /** What the right arrow opens, when it is not what Enter does. */
  more?: () => void;
  /** Shown for what it is, with the reason next to it. */
  disabled?: boolean;
  run: () => void;
}

interface PivotGroup {
  type: string;
  outgoing: boolean;
  count: number;
}

export type PaletteLevel = 'root' | 'pivot' | 'report' | 'case' | 'dashboard' | 'report-target' | 'ask';

const SCOPES: { prefix: string; label: string; types?: string[] }[] = [
  { prefix: '>', label: 'Commands' },
  { prefix: '@', label: 'Entities', types: ['Stix-Domain-Object'] },
  { prefix: '#', label: 'Labels' },
  { prefix: 'malware:', label: 'Malware', types: ['Malware'] },
  { prefix: 'ioc:', label: 'Indicators', types: ['Indicator', 'Stix-Cyber-Observable'] },
  { prefix: 'report:', label: 'Reports', types: ['Report'] },
];

const CREATE_LABEL = { report: 'report', case: 'incident response case', dashboard: 'dashboard' };

const CommandPalette = ({ mode, keyword, current, onClose, askAI }: {
  mode: PaletteLevel;
  keyword: string;
  /** Entity of the page on screen, if any: what the commands act on. */
  current: EntityRef | null;
  onClose: () => void;
  /** Search in natural language, unless it is turned off. */
  askAI?: AskAI;
}) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const computeLink = useComputeLink();
  const canEdit = useGranted([KNOWLEDGE_KNUPDATE]);
  const [level, setLevel] = useState<PaletteLevel>(mode);
  const [group, setGroup] = useState<PivotGroup | null>(null);
  const [contextOn, setContextOn] = useState(true);
  const [input, setInput] = useState(mode === 'root' ? keyword : '');
  const [index, setIndex] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const field = useRef<HTMLInputElement>(null);

  const context = contextOn ? current : null;
  const scope = level === 'root' ? SCOPES.find(({ prefix }) => input.toLowerCase().startsWith(prefix)) : undefined;
  const text = (scope ? input.slice(scope.prefix.length) : input).trim();
  const search = useDebounced(text);
  const lower = text.toLowerCase();
  const values = bulkValues(text);
  const isList = isValueList(values);
  const matches = (...words: (string | undefined)[]) => !lower || words.join(' ').toLowerCase().includes(lower);

  // "apt" means APT28 before CAPTCHA.
  const startsWord = (label: string) => ` ${label.toLowerCase()}`.includes(` ${lower}`);

  const isCreate = level === 'report' || level === 'case' || level === 'dashboard';
  const searchable = level === 'root' && !isList && scope?.prefix !== '>' && scope?.prefix !== '#' && (search.length > 1 || !!scope?.types);
  const { data: found, loading: searching } = useSearchQuery<globalSearchQueriesSuggestionsQuery>(
    suggestionsQuery,
    { search: search || null, types: scope?.types ?? ['Stix-Core-Object'], orderBy: search ? '_score' : 'updated_at' },
    { skip: !searchable },
  );
  const { data: pivots } = useSearchQuery<globalSearchQueriesPivotQuery>(pivotQuery, { id: context?.id ?? '' }, { skip: !context });
  const { data: labels } = useSearchQuery<globalSearchQueriesLabelsQuery>(labelsQuery, { search: search || null }, { skip: scope?.prefix !== '#' });
  const { data: relations } = useSearchQuery<globalSearchQueriesRelationsQuery>(relationsQuery, { fromOrToId: [context?.id ?? ''], first: 200 }, { skip: !context });
  const { data: groupRelations, loading: groupLoading } = useSearchQuery<globalSearchQueriesRelationsQuery>(
    relationsQuery,
    { ...(group?.outgoing ? { fromId: [context?.id ?? ''] } : { toId: [context?.id ?? ''] }), relationshipType: [group?.type ?? ''], first: 100 },
    { skip: !context || !group },
  );
  const { data: reports } = useSearchQuery<globalSearchQueriesReportsQuery>(reportsQuery, {}, { skip: level !== 'report-target' });
  const { data: bookmarks } = useSearchQuery<globalSearchQueriesBookmarksQuery>(bookmarksQuery, {});
  const pages = useNavSearch(level === 'root' && (!scope || scope.prefix === '>') ? text : '');

  const favorites = nodesOf(bookmarks?.bookmarks);
  const isFavorite = !!context && favorites.some(({ id }) => id === context.id);

  const go = (path: string | undefined) => {
    onClose();
    if (path) navigate(path);
  };
  const enter = (next: PaletteLevel, nextInput = '') => {
    setLevel(next);
    setInput(nextInput);
    setIndex(0);
    field.current?.focus();
  };
  const openGroup = (next: PivotGroup) => {
    setGroup(next);
    enter('pivot');
  };
  const jump = (entity: EntityRef, via?: string) => {
    if (via) announceVia(via);
    go(computeLink({ id: entity.id, entity_type: entity.type }));
  };
  const resultsPath = (keyword: string) => `/dashboard/search/knowledge/${encodeURIComponent(keyword)}`;
  const openResults = () => go(resultsPath(text));
  const openBulk = (toSearch: string[]) => go(`/dashboard/search_bulk${toSearch.length ? `?q=${encodeURIComponent(toSearch.join('\n'))}` : ''}`);
  const askWith = (agentSlug?: string) => {
    onClose();
    askAI?.ask(text, agentSlug);
  };

  const command = (key: string, groupName: string, icon: ReactNode, label: string, run: () => void, keys: string[] = [], sub?: string): Row => (
    { key, group: groupName, icon, label, run, keys, sub }
  );

  const exportStix = async (entity: EntityRef) => {
    onClose();
    const response = await fetchQuery<globalSearchQueriesStixQuery>(stixQuery, { id: entity.id }).toPromise();
    const stix = response?.stixCoreObject?.toStix;
    if (!stix) {
      MESSAGING$.notifyError('This entity could not be exported');
      return;
    }
    const url = URL.createObjectURL(new Blob([stix], { type: 'application/json' }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${entity.name.replace(/[^\w.-]+/g, '_')}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  const enrich = async (entity: EntityRef) => {
    const connectors = (pivots?.stixCoreObject?.connectors ?? []).flatMap((connector) => (connector ? [connector.id] : []));
    onClose();
    if (!connectors.length) {
      MESSAGING$.notifyWarning('No enrichment connector is running for this type of entity');
      return;
    }
    await runMutation(enrichMutation, { id: entity.id, connectorIds: connectors });
    MESSAGING$.notifySuccess(`Enrichment requested from ${plural(connectors.length, 'connector')}`);
  };
  const toggleFavorite = async (entity: EntityRef) => {
    onClose();
    if (isFavorite) await runMutation(bookmarkDelete, { id: entity.id });
    else await runMutation(bookmarkAdd, { id: entity.id, type: entity.type });
    MESSAGING$.notifySuccess(isFavorite ? `${entity.name} removed from favorites` : `${entity.name} added to favorites`);
  };
  const addToReport = async (reportId: string, reportName: string) => {
    if (!current) return;
    onClose();
    await runMutation(containerObjectAdd, { id: reportId, toId: current.id });
    MESSAGING$.notifySuccess(`${current.name} added to ${reportName}`);
  };
  const create = async () => {
    if (text.length < 2) return;
    onClose();
    if (level === 'report') {
      const response = await runMutation<globalSearchQueriesReportAddMutation>(reportAdd, { input: { name: text, published: new Date().toISOString() } });
      navigate(`/dashboard/analyses/reports/${response.reportAdd?.id}`);
    } else if (level === 'case') {
      const response = await runMutation<globalSearchQueriesCaseAddMutation>(caseAdd, { input: { name: text } });
      navigate(`/dashboard/cases/incidents/${response.caseIncidentAdd?.id}`);
    } else {
      const response = await runMutation<globalSearchQueriesWorkspaceAddMutation>(workspaceAdd, { input: { name: text, type: 'dashboard' } });
      navigate(`/dashboard/workspaces/dashboards/${response.workspaceAdd?.id}`);
    }
  };

  const relationRow = (relation: SearchRelation, groupName: string): Row[] => {
    const outgoing = toRef(relation.from)?.id === context?.id;
    const other = toRef(outgoing ? relation.to : relation.from);
    if (!other) return [];
    const via = verb(relation.relationship_type, outgoing);
    return [{
      key: relation.id,
      group: groupName,
      icon: <ItemIcon type={other.type} size="small" />,
      label: other.name,
      sub: t_i18n(`entity_${other.type}`),
      inferred: relation.is_inferred,
      run: () => jump(other, via),
    }];
  };

  const buildRows = (): Row[] => {
    if (isCreate) {
      return [command('create', 'Create', <Icon name="plus" size={16} />, text ? `Create ${CREATE_LABEL[level]} "${text}"` : `Type a name for the ${CREATE_LABEL[level]}`, create, ['↵'])];
    }
    if (level === 'report-target') {
      return nodesOf(reports?.reports).filter(({ name }) => matches(name))
        .map((report) => command(report.id, `Add ${current?.name ?? ''} to a report`, <ItemIcon type="Report" size="small" />, report.name, () => addToReport(report.id, report.name)));
    }
    if (level === 'pivot' && group) {
      const title = `${capitalize(verb(group.type, group.outgoing))} · ${group.count}`;
      return nodesOf<SearchRelation>(groupRelations?.stixCoreRelationships).flatMap((relation) => relationRow(relation, title))
        .filter((row) => matches(row.label))
        .sort((a, b) => Number(startsWord(b.label)) - Number(startsWord(a.label)));
    }
    if (level === 'ask' && askAI) {
      const icon = <Icon name="sparkles" size={16} />;
      const title = text ? `Ask AI: "${text}"` : 'Type your question';
      if (askAI.unavailable || !text || askAI.agents.length < 2) {
        return [{ ...command('ask', 'Ask AI', icon, title, () => askWith(), text ? ['↵'] : [], askAI.unavailable), disabled: !!askAI.unavailable || !text }];
      }
      return askAI.agents.map((agent) => command(agent.id, title, icon, agent.name, () => askWith(agent.slug), [], agent.description));
    }
    if (scope?.prefix === '#') {
      return nodesOf(labels?.labels).map((label) => command(
        label.id,
        'Labels',
        <Icon name="tag" size={16} />,
        `#${label.value}`,
        () => go(resultsPath(label.value ?? '')),
      ));
    }

    const rows: Row[] = [];
    if (isAnId(text)) rows.push(command('id', 'Search', <Icon name="arrow-right" size={16} />, 'Open this ID', () => go(`/dashboard/id/${text}`), ['↵']));
    const commandsOnly = scope?.prefix === '>';
    const bulkRow = command('bulk', 'Search', <Icon name="list" size={16} />, `Bulk search: ${values.length} values`, () => openBulk(values));
    if (isList && !commandsOnly) rows.push(bulkRow);
    // First, so that Enter searches as in any search bar. Only a pasted list comes before.
    if (text && !commandsOnly) rows.push(command('all', 'Search', <Icon name="search" size={16} />, `Search "${text}"`, openResults, isList ? [] : ['↵']));
    if (values.length > 1 && !isList && !commandsOnly) rows.push(bulkRow);
    if (text && !scope && !isList && askAI) {
      const [agent, ...others] = askAI.agents;
      const more = others.length ? () => enter('ask', text) : undefined;
      rows.push({
        ...command('ai', 'Search', <Icon name="sparkles" size={16} />, `Ask AI: "${text}"`, () => askWith(), more ? ['→'] : [], askAI.unavailable ?? agent?.name),
        disabled: !!askAI.unavailable,
        more,
      });
    }
    if (!scope && context) {
      const groups: PivotGroup[] = [
        ...(pivots?.outgoing ?? []).flatMap((d) => (d?.value ? [{ type: d.label.toLowerCase(), outgoing: true, count: d.value }] : [])),
        ...(pivots?.incoming ?? []).flatMap((d) => (d?.value ? [{ type: d.label.toLowerCase(), outgoing: false, count: d.value }] : [])),
      ].sort((a, b) => b.count - a.count);
      groups.filter((g) => matches(verb(g.type, g.outgoing))).forEach((g) => rows.push({
        key: `${g.type}-${g.outgoing}`,
        group: `Pivot from ${context.name}`,
        icon: <Icon name="waypoints" size={16} />,
        label: capitalize(verb(g.type, g.outgoing)),
        sub: String(g.count),
        keys: ['→'],
        opens: true,
        run: () => openGroup(g),
      }));
      if (lower.length > 1) {
        nodesOf<SearchRelation>(relations?.stixCoreRelationships).filter((relation) => {
          const outgoing = toRef(relation.from)?.id === context.id;
          const other = toRef(outgoing ? relation.to : relation.from);
          return `${verb(relation.relationship_type, outgoing)} ${other?.name}`.toLowerCase().includes(lower);
        }).slice(0, 6).forEach((relation) => {
          const outgoing = toRef(relation.from)?.id === context.id;
          rows.push(...relationRow(relation, `${capitalize(verb(relation.relationship_type, outgoing))} · matches`));
        });
      }
    }
    if (searchable) {
      nodesOf(found?.stixCoreObjects).forEach((node) => {
        const entity = toRef(node);
        if (entity && entity.id !== context?.id) {
          rows.push({ key: `k-${entity.id}`, group: scope?.label ?? 'Knowledge', icon: <ItemIcon type={entity.type} size="small" />, label: entity.name, sub: t_i18n(`entity_${entity.type}`), run: () => jump(entity) });
        }
      });
    }
    if (!scope || commandsOnly) {
      const commands: Row[] = [];
      if (context) {
        const title = context.name;
        if (canEdit) {
          commands.push({ ...command('a-report', title, <Icon name="file-text" size={16} />, 'Add to report', () => enter('report-target'), ['A', 'R']), opens: true });
          commands.push(command('a-enrich', title, <Icon name="sparkles" size={16} />, 'Enrich', () => enrich(context)));
        }
        commands.push(command('a-stix', title, <Icon name="download" size={16} />, 'Export as STIX', () => exportStix(context)));
        commands.push(command('a-fav', title, <Icon name="star" size={16} />, isFavorite ? 'Remove from favorites' : 'Add to favorites', () => toggleFavorite(context)));
      }
      if (canEdit) {
        commands.push({ ...command('c-report', 'Actions', <Icon name="plus" size={16} />, 'Create report', () => enter('report'), ['C', 'R']), opens: true });
        commands.push({ ...command('c-case', 'Actions', <Icon name="plus" size={16} />, 'Create case', () => enter('case'), ['C', 'C']), opens: true });
        commands.push({ ...command('c-dashboard', 'Actions', <Icon name="plus" size={16} />, 'Create dashboard', () => enter('dashboard'), ['C', 'D']), opens: true });
      }
      commands.push(command('n-back', 'Navigation', <Icon name="arrow-left" size={16} />, 'Go back', () => {
        onClose();
        navigate(-1);
      }));
      commands.push(command('n-home', 'Navigation', <Icon name="house" size={16} />, 'Home', () => go('/dashboard')));
      commands.push(command('n-inbox', 'Navigation', <Icon name="inbox" size={16} />, 'Notifications', () => go('/dashboard/profile/notifications')));
      commands.push(command('n-advanced', 'Navigation', <Icon name="search" size={16} />, 'Advanced search', () => go('/dashboard/search/knowledge?classic=1')));
      commands.push(command('n-bulk', 'Navigation', <Icon name="list" size={16} />, 'Bulk search', () => openBulk([])));
      if (askAI) commands.push({ ...command('n-ask', 'Navigation', <Icon name="sparkles" size={16} />, 'Ask AI', () => enter('ask')), opens: true });
      commands.push(command('n-files', 'Navigation', <Icon name="file-text" size={16} />, 'Search in files', () => go(`/dashboard/search/files${text ? `/${encodeURIComponent(text)}` : ''}`)));
      rows.push(...commands.filter((row) => matches(row.label, row.group)));
      pages.slice(0, 5).forEach((page) => rows.push(command(`p-${page.path}`, 'Pages', <Icon name="arrow-right" size={16} />, page.label, () => go(page.path), [], page.parents.join(' / '))));
      if (!text) {
        favorites.slice(0, 5).forEach((node) => {
          const entity = toRef(node);
          if (entity) rows.push({ key: `f-${entity.id}`, group: 'Favorites', icon: <ItemIcon type={entity.type} size="small" />, label: entity.name, run: () => jump(entity) });
        });
      }
    }
    return rows;
  };

  const rows = buildRows();
  const active = Math.min(index, Math.max(rows.length - 1, 0));

  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  // Opened to type, over the current search if there is one.
  useEffect(() => {
    field.current?.focus();
    field.current?.select();
    const onPointerDown = (event: PointerEvent) => {
      if (!box.current?.contains(event.target as Node)) onClose();
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, []);

  const up = () => {
    if (level === 'root') setContextOn(false);
    else {
      setGroup(null);
      enter('root');
    }
  };
  const run = (row: Row | undefined) => {
    if (row && !row.disabled) row.run();
  };
  const onPaste = (event: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = event.clipboardData.getData('text');
    if (!/[\r\n]/.test(pasted.trim())) return;
    event.preventDefault();
    const { selectionStart, selectionEnd } = event.currentTarget;
    setInput(input.slice(0, selectionStart ?? input.length) + joinLines(pasted) + input.slice(selectionEnd ?? input.length));
    setIndex(0);
  };
  const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing) return;
    const handle = (action: () => void) => {
      event.preventDefault();
      event.stopPropagation();
      action();
    };
    if (event.key === 'ArrowDown') handle(() => setIndex((active + 1) % Math.max(rows.length, 1)));
    else if (event.key === 'ArrowUp') handle(() => setIndex((active - 1 + rows.length) % Math.max(rows.length, 1)));
    else if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && text) handle(openResults);
    else if (event.key === 'Enter') handle(() => run(rows[active]));
    else if (event.key === 'ArrowRight' && (rows[active]?.more || rows[active]?.opens) && event.currentTarget.selectionStart === input.length) handle(rows[active].more ?? rows[active].run);
    else if (event.key === 'Backspace' && !input) handle(up);
    else if (event.key === 'Escape' && input) handle(() => setInput(''));
    else if (event.key === 'Escape') handle(level === 'root' ? onClose : up);
    else if (event.key === 'Tab') onClose();
  };

  const chip = [
    context && level !== 'ask' && level !== 'case' && level !== 'dashboard' && level !== 'report' ? context.name : null,
    level === 'pivot' && group ? capitalize(verb(group.type, group.outgoing)) : null,
    isCreate ? `New ${CREATE_LABEL[level]}` : null,
    level === 'report-target' ? 'Add to report' : null,
    level === 'ask' ? 'Ask AI' : null,
    scope ? scope.label : null,
  ].filter(Boolean).join(' › ');
  let placeholder = 'Search or run a command...';
  if (isCreate) placeholder = 'Name...';
  else if (level === 'ask') placeholder = 'Ask your question...';
  else if (level === 'pivot') placeholder = 'Filter...';
  else if (context) placeholder = `Search, or act on ${context.name}...`;
  const waiting = (searchable && (searching || search !== text)) || (level === 'pivot' && groupLoading);

  return (
    <div className="gs-palette" role="search" ref={box}>
      <div className="gs-palette-input">
        <Icon name="search" size={16} />
        {chip && <span className="gs-chip">{chip}</span>}
        <input
          ref={field}
          value={input}
          placeholder={placeholder}
          role="combobox"
          aria-expanded
          aria-controls="gs-palette-list"
          aria-activedescendant={rows[active] ? `gs-row-${active}` : undefined}
          aria-label="Search the platform"
          autoComplete="off"
          onChange={(event) => {
            setInput(event.target.value);
            setIndex(0);
          }}
          onKeyDown={onKeyDown}
          onPaste={onPaste}
        />
        <Kbd>Esc</Kbd>
      </div>
      <div className="gs-palette-drop">
        {level === 'root' && (
          <div className="gs-scopes">
            {SCOPES.map(({ prefix, label }) => (
              <button
                type="button"
                key={prefix}
                className={scope?.prefix === prefix ? 'on' : ''}
                onClick={() => {
                  setInput(scope?.prefix === prefix ? text : prefix + text);
                  field.current?.focus();
                }}
              >
                <b>{prefix}</b>
                {label}
              </button>
            ))}
          </div>
        )}
        <div className="gs-palette-list" id="gs-palette-list" role="listbox" aria-label="Results" ref={list}>
          {rows.map((row, i) => (
            <React.Fragment key={row.key}>
              {row.group !== rows[i - 1]?.group && <div className="gs-group-title">{row.group}</div>}
              <button
                type="button"
                id={`gs-row-${i}`}
                role="option"
                aria-selected={i === active}
                aria-disabled={row.disabled}
                tabIndex={-1}
                className={`gs-row ${i === active ? 'on' : ''}`}
                onMouseMove={({ movementX, movementY }) => (movementX || movementY) && i !== active && setIndex(i)}
                onClick={() => run(row)}
              >
                {row.icon}
                <span className="gs-grow gs-ellipsis">{row.label}</span>
                {row.inferred && <Inferred />}
                {row.sub && <span className="gs-mute">{row.sub}</span>}
                {row.keys?.map((key, position) => <Kbd key={`${position}-${key}`}>{key}</Kbd>)}
              </button>
            </React.Fragment>
          ))}
          {rows.length === 0 && <div className="gs-empty">{waiting ? 'Loading...' : 'No matching result'}</div>}
        </div>
        <div className="gs-palette-foot">
          <span>↑ ↓ Navigate · ↵ Select · → Open group · ⌫ {level === 'root' ? 'Clear context' : 'Back'}</span>
          <span className="gs-foot-actions">
            {waiting && rows.length > 0 && <span>Searching...</span>}
            {level === 'root' && askAI && (
              <Button size="sm" priority="tertiary" onClick={() => enter('ask', scope ? '' : text)}>Ask AI</Button>
            )}
            {level === 'root' && (
              <Button size="sm" priority="tertiary" onClick={() => openBulk(scope?.prefix === '>' ? [] : values)}>Bulk search</Button>
            )}
          </span>
        </div>
      </div>
    </div>
  );
};

export default CommandPalette;
