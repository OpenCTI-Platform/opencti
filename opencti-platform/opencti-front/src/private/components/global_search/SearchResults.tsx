import { Button, Switch } from '@filigran/design-system';
import React, { ReactNode, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import ItemIcon from '../../../components/ItemIcon';
import { useComputeLink } from '../../../utils/hooks/useAppData';
import { useFormatter } from '../../../components/i18n';
import { fetchQuery, MESSAGING$ } from '../../../relay/environment';
import { bestMatch } from './bestMatch';
import { ago, Empty, Inferred, Markings, nodesOf, Seg, toRef, TypeLabel, useDebounced, SearchNode, SearchPage, SearchRelation, useSearchQuery, verb } from './globalSearchKit';
import { relationsQuery, searchCountsQuery, searchQuery } from './globalSearchQueries';
import type { globalSearchQueriesSearchQuery } from './__generated__/globalSearchQueriesSearchQuery.graphql';
import type { globalSearchQueriesSearchCountsQuery } from './__generated__/globalSearchQueriesSearchCountsQuery.graphql';
import type { globalSearchQueriesRelationsQuery } from './__generated__/globalSearchQueriesRelationsQuery.graphql';

// Same order as the left bar.
const CATEGORIES: [string, string[]][] = [
  ['Threats', ['Threat-Actor-Group', 'Threat-Actor-Individual', 'Intrusion-Set', 'Campaign']],
  ['Arsenal', ['Malware', 'Channel', 'Tool', 'Vulnerability', 'Attack-Pattern']],
  ['Observations', ['Indicator', 'Infrastructure']],
  ['Analyses', ['Report', 'Grouping', 'Malware-Analysis', 'Note', 'External-Reference']],
  ['Cases', ['Case-Incident', 'Case-Rfi', 'Case-Rft', 'Task', 'Feedback']],
];

const Highlight = ({ text, query }: { text: string; query: string }): ReactNode => {
  const at = query ? text.toLowerCase().indexOf(query.toLowerCase()) : -1;
  if (at < 0) return text;
  return <>{text.slice(0, at)}<mark>{text.slice(at, at + query.length)}</mark>{text.slice(at + query.length)}</>;
};

const reasonOf = (node: SearchNode, query: string) => {
  const has = (value?: string | null) => !!value && value.toLowerCase().includes(query.toLowerCase());
  if (!query) return 'Recent';
  if (has(node.representative.main)) return 'Name';
  if (node.aliases?.some(has)) return 'Alias';
  if (has(node.representative.secondary)) return 'Description';
  return 'Content';
};

const RelationLine = ({ relation, centerId }: { relation: SearchRelation; centerId: string }) => {
  const outgoing = toRef(relation.from)?.id === centerId;
  const other = toRef(outgoing ? relation.to : relation.from);
  if (!other) return null;
  return (
    <div className="gs-relation">
      <span className="gs-mute">{verb(relation.relationship_type, outgoing)}</span>
      <ItemIcon type={other.type} size="small" />
      <span className="gs-ellipsis">{other.name}</span>
      {relation.is_inferred && <Inferred />}
    </div>
  );
};

const Peek = ({ node, query, showInferred }: { node: SearchNode; query: string; showInferred: boolean }) => {
  const navigate = useNavigate();
  const computeLink = useComputeLink();
  const { data, loading } = useSearchQuery<globalSearchQueriesRelationsQuery>(relationsQuery, { fromOrToId: [node.id], first: 12 });
  const relations = nodesOf<SearchRelation>(data?.stixCoreRelationships).filter((relation) => showInferred || !relation.is_inferred);
  const inferred = relations.find((relation) => relation.is_inferred);
  const link = computeLink({ id: node.id, entity_type: node.entity_type });
  return (
    <>
      <span className="gs-mute gs-inline"><ItemIcon type={node.entity_type} size="small" /><TypeLabel type={node.entity_type} /></span>
      <h2>{node.representative.main}</h2>
      {!!node.aliases?.length && <p className="gs-mute">Also known as {node.aliases.join(', ')}</p>}
      <div className="gs-pills">
        <Markings markings={node.objectMarking} />
        {node.confidence != null && <span className="gs-tag">Confidence {node.confidence}</span>}
        <span className="gs-tag">Matched on {reasonOf(node, query).toLowerCase()}</span>
      </div>
      {node.representative.secondary && <p className="gs-clamp">{node.representative.secondary}</p>}
      <h3>Key relationships{relations.length > 0 && ` · ${data?.stixCoreRelationships?.pageInfo.globalCount}`}</h3>
      {relations.slice(0, 7).map((relation) => <RelationLine key={relation.id} relation={relation} centerId={node.id} />)}
      {!loading && !relations.length && <span className="gs-mute">None</span>}
      {inferred && (
        <div className="gs-notice inferred"><span><b>Why it is inferred</b><br />{inferred.x_opencti_inferences?.[0]?.rule.description ?? 'Rule not available'}</span></div>
      )}
      <div className="gs-actions">
        <Button disabled={!link} onClick={() => link && navigate(link)}>Open</Button>
      </div>
    </>
  );
};

const PAGE_SIZE = 100;
/** Results loaded after the first page, for one search. */
interface More {
  key: string;
  nodes: SearchNode[];
  cursor: string;
  hasNext: boolean;
}

const SearchResults = ({ keyword: query }: { keyword: string }) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [params, setParams] = useSearchParams();
  const type = params.get('type') ?? '';
  const [view, setView] = useState<'grouped' | 'list'>('grouped');
  const [showInferred, setShowInferred] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const search = query.trim();

  const computeLink = useComputeLink();
  const list = useRef<HTMLDivElement>(null);
  const [more, setMore] = useState<More | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const variables: globalSearchQueriesSearchQuery['variables'] = {
    search: search || null,
    types: [type || 'Stix-Core-Object'],
    first: PAGE_SIZE,
    orderBy: search ? '_score' : 'updated_at',
    orderMode: 'desc',
  };
  const { data, loading } = useSearchQuery<globalSearchQueriesSearchQuery>(searchQuery, variables);
  const { data: countData } = useSearchQuery<globalSearchQueriesSearchCountsQuery>(searchCountsQuery, { search: search || null });
  const counts = new Map((countData?.stixCoreObjectsDistribution ?? []).flatMap((d): [string, number][] => (d ? [[d.label, d.value ?? 0]] : [])));
  const total = [...counts.values()].reduce((sum, value) => sum + value, 0);
  const firstPage = nodesOf<SearchNode>(data?.globalSearch);
  const searchKey = `${type}|${search}`;
  const next = more?.key === searchKey ? more : null;
  const seen = new Set(firstPage.map(({ id }) => id));
  const results = [...firstPage, ...(next?.nodes ?? []).filter(({ id }) => !seen.has(id))];
  const pageInfo = data?.globalSearch?.pageInfo;
  // The API still announces a next page when the last one is exactly full: the count settles it.
  const hasNext = !loading && results.length < (pageInfo?.globalCount ?? 0) && (next ? next.hasNext : !!pageInfo?.hasNextPage);
  const loadMore = () => {
    const after = next?.cursor ?? pageInfo?.endCursor;
    setLoadingMore(true);
    fetchQuery<globalSearchQueriesSearchQuery>(searchQuery, { ...variables, after }).toPromise()
      .then((response) => {
        const page = response?.globalSearch;
        if (!page) return;
        // Kept with its search: the answer of a search left meanwhile is not shown.
        setMore({
          key: searchKey,
          nodes: [...(next?.nodes ?? []), ...nodesOf<SearchNode>(page)],
          cursor: page.pageInfo.endCursor,
          hasNext: page.pageInfo.hasNextPage,
        });
      })
      .catch(() => MESSAGING$.notifyError('The next results could not be loaded'))
      .finally(() => setLoadingMore(false));
  };
  // From the first page only: it must not change under the reader when more results load.
  const best = !type && view === 'grouped' ? bestMatch(firstPage, search) : undefined;
  const current = results.find(({ id }) => id === selected) ?? best ?? results[0];
  // Going down the list with the arrows does not ask for every preview on the way.
  const previewed = useDebounced(current, 150);

  const known = CATEGORIES.flatMap(([, types]) => types);
  const others = [...counts.keys()].filter((label) => !known.includes(label));
  const categories: [string, string[]][] = [...CATEGORIES, ['Other', others]];
  const showType = (next: string) => setParams(next ? { type: next } : {});

  // The results are links in reading order: the arrows go from one to the next, Enter opens, Tab still works.
  const links = () => [...(list.current?.querySelectorAll<HTMLAnchorElement>('a[data-result]') ?? [])];
  const onKeyDown = (event: React.KeyboardEvent) => {
    if ((event.key !== 'ArrowDown' && event.key !== 'ArrowUp') || event.altKey || event.metaKey || event.ctrlKey) return;
    const all = links();
    const at = all.indexOf(document.activeElement as HTMLAnchorElement);
    if (at < 0) return;
    event.preventDefault();
    all[at + (event.key === 'ArrowDown' ? 1 : -1)]?.focus();
  };
  // A click beside the name shows the preview, as moving to it with the keyboard does.
  const onClick = ({ target }: React.MouseEvent) => {
    const id = (target as HTMLElement).closest<HTMLElement>('[data-node]')?.dataset.node;
    if (id) setSelected(id);
  };
  // Coming from the search bar, the arrows work right away. Someone already typing or clicking elsewhere is left alone.
  const ready = !loading && results.length > 0;
  useEffect(() => {
    if (ready && document.activeElement === document.body) links()[0]?.focus({ preventScroll: true });
  }, [ready, search]);

  const nameOf = (node: SearchNode) => {
    const link = computeLink({ id: node.id, entity_type: node.entity_type });
    const name = <Highlight text={node.representative.main} query={search} />;
    return link
      ? <Link to={link} data-result className="gs-ellipsis" onFocus={() => setSelected(node.id)}>{name}</Link>
      : <span className="gs-ellipsis">{name}</span>;
  };
  const row = (node: SearchNode) => (
    <div key={node.id} data-node={node.id} className={`gs-row ${node === current ? 'on' : ''}`}>
      <ItemIcon type={node.entity_type} size="small" />
      <span className="gs-grow">
        {nameOf(node)}
        <small className="gs-ellipsis"><Highlight text={node.representative.secondary || `Updated ${ago(node.updated_at)}`} query={search} /></small>
      </span>
      <span className="gs-tag">{reasonOf(node, search)}</span>
      <Markings markings={node.objectMarking} />
    </div>
  );
  const groups = categories.flatMap(([, types]) => types)
    .map((label) => ({ label, nodes: results.filter((node) => node.entity_type === label && node !== best) }))
    .filter(({ nodes }) => nodes.length);

  return (
    <SearchPage
      title={query ? `Results for "${query}"` : 'Recently updated'}
      actions={(
        <>
          <span className="gs-grow" />
          <Seg label="View" value={view} onChange={setView} options={[{ value: 'grouped', label: 'Grouped' }, { value: 'list', label: 'By relevance' }]} />
          <Button priority="tertiary" size="sm" onClick={() => navigate(`${pathname}?classic=1`)}>Advanced search</Button>
        </>
      )}
    >
      <div className="gs-frame gs-results">
        <aside className="gs-facets">
          <button type="button" className={`gs-row ${type ? '' : 'on'}`} onClick={() => showType('')}><span className="gs-grow">All results</span><small>{total}</small></button>
          {categories.map(([category, types]) => {
            const visible = types.filter((label) => counts.get(label));
            return visible.length > 0 && (
              <div key={category}>
                <h3>{category}</h3>
                {visible.map((label) => (
                  <button type="button" key={label} className={`gs-row ${type === label ? 'on' : ''}`} onClick={() => showType(label)}>
                    <ItemIcon type={label} size="small" />
                    <span className="gs-grow gs-ellipsis">{t_i18n(`entity_${label}`)}</span>
                    <small>{counts.get(label)}</small>
                  </button>
                ))}
              </div>
            );
          })}
          <h3>Options</h3>
          <Switch label="Show inferred" checked={showInferred} onCheckedChange={setShowInferred} />
        </aside>
        {/* The links inside carry the focus and the action: this only adds the arrows and the preview on click */}
        {/* eslint-disable-next-line jsx-a11y/no-static-element-interactions */}
        <div className="gs-main" ref={list} onKeyDown={onKeyDown} onClick={onClick}>
          {best && (
            <div data-node={best.id} className={`gs-best ${best === current ? 'on' : ''}`}>
              <small>Best match</small>
              <span className="gs-inline"><ItemIcon type={best.entity_type} size="small" /><strong>{nameOf(best)}</strong><Markings markings={best.objectMarking} /></span>
              <span className="gs-mute"><TypeLabel type={best.entity_type} />{best.aliases?.length ? ` · Also known as ${best.aliases.join(', ')}` : ''}</span>
            </div>
          )}
          {view === 'list' && results.map(row)}
          {view === 'grouped' && groups.map(({ label, nodes }) => (
            <div key={label}>
              <div className="gs-group-title">
                <span>{t_i18n(`entity_${label}`)} · {counts.get(label) ?? nodes.length}</span>
                {!type && (counts.get(label) ?? nodes.length) > 4 && <button type="button" onClick={() => showType(label)}>Show all</button>}
              </div>
              {(type ? nodes : nodes.slice(0, 4)).map(row)}
            </div>
          ))}
          {/* The groups show four results each: more of them come with "Show all" */}
          {(type || view === 'list') && hasNext && (
            <div className="gs-load-more">
              <span className="gs-mute">{results.length} of {pageInfo?.globalCount}</span>
              <Button priority="secondary" size="sm" disabled={loadingMore} onClick={loadMore}>{loadingMore ? 'Loading...' : 'Load more'}</Button>
            </div>
          )}
          {!results.length && <Empty>{loading ? 'Searching...' : 'No results.'}</Empty>}
        </div>
        <aside className="gs-side">{previewed && <Peek key={previewed.id} node={previewed} query={search} showInferred={showInferred} />}</aside>
      </div>
    </SearchPage>
  );
};

export default SearchResults;
