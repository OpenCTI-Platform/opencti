import { Button, Icon } from '@filigran/design-system';
import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import ItemIcon from '../../../components/ItemIcon';
import { fetchQuery, MESSAGING$ } from '../../../relay/environment';
import { IS_MAC } from '../../../utils/keyboard';
import { clearVisits, recentVisits, setVia, useVisits, Visit } from './visitHistory';
import { ago, Kbd, nodesOf, Seg, TypeLabel, runMutation, SearchRelation, verb } from './globalSearchKit';
import { relationsQuery, workspaceAdd } from './globalSearchQueries';
import type { globalSearchQueriesRelationsQuery } from './__generated__/globalSearchQueriesRelationsQuery.graphql';
import type { globalSearchQueriesWorkspaceAddMutation } from './__generated__/globalSearchQueriesWorkspaceAddMutation.graphql';

const VisitIcon = ({ visit }: { visit: Visit }) => (visit.entityId ? <ItemIcon type={visit.type} size="small" /> : <Icon name="file-text" size={16} />);
const VisitText = ({ visit }: { visit: Visit }) => (
  <span className="gs-grow">
    <span className="gs-ellipsis">{visit.name}</span>
    <small>{visit.entityId ? <TypeLabel type={visit.type} /> : 'Page'}</small>
  </span>
);

const HistoryPanel = ({ onClose }: { onClose: () => void }) => {
  const visits = useVisits();
  const navigate = useNavigate();
  const [mode, setMode] = useState<'list' | 'path'>('list');
  const [saved, setSaved] = useState<string | null>(null);
  const panel = useRef<HTMLDivElement>(null);
  const path = visits.slice(-8);
  const entities = [...new Set(path.flatMap((visit) => (visit.entityId ? [visit.entityId] : [])))];

  useEffect(() => {
    const onPointer = (event: PointerEvent) => {
      const target = event.target as HTMLElement;
      if (!panel.current?.contains(target) && !target.closest('[data-gs-history-toggle]')) onClose();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('pointerdown', onPointer);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onPointer);
      document.removeEventListener('keydown', onKey);
    };
  }, [onClose]);

  // A hop made with the regular links: the relationship between the two entities, if there is one, is read from the platform.
  useEffect(() => {
    if (mode !== 'path') return;
    path.forEach((visit, i) => {
      const previous = path[i - 1];
      if (!visit.entityId || !previous?.entityId || visit.via !== undefined) return;
      const read = (fromId: string, toId: string) => fetchQuery<globalSearchQueriesRelationsQuery>(relationsQuery, { fromId: [fromId], toId: [toId], first: 1 }).toPromise();
      Promise.all([read(previous.entityId, visit.entityId), read(visit.entityId, previous.entityId)]).then(([out, back]) => {
        const [forward] = nodesOf<SearchRelation>(out?.stixCoreRelationships);
        const [inverse] = nodesOf<SearchRelation>(back?.stixCoreRelationships);
        if (forward) setVia(visit, verb(forward.relationship_type));
        else setVia(visit, inverse ? verb(inverse.relationship_type, false) : '');
      }).catch(() => undefined);
    });
  }, [mode, visits.length]);

  const go = (visit: Visit) => {
    navigate(visit.path);
    onClose();
  };
  const saveTrail = async () => {
    const response = await runMutation<globalSearchQueriesWorkspaceAddMutation>(workspaceAdd, {
      input: { type: 'investigation', name: `Trail: ${path.filter((v) => v.entityId).map((v) => v.name).join(' → ')}`.slice(0, 200), investigated_entities_ids: entities },
    });
    if (response.workspaceAdd) {
      setSaved(response.workspaceAdd.id);
      MESSAGING$.notifySuccess('Trail saved as an investigation');
    }
  };

  return (
    <div className="gs-history" ref={panel} role="region" aria-label="Navigation history">
      <div className="gs-history-head">
        <strong>Recently visited</strong>
        <Seg label="History mode" value={mode} onChange={setMode} options={[{ value: 'list', label: 'List' }, { value: 'path', label: 'Path' }]} />
        <Kbd>{IS_MAC ? '⌘ ⇧ H' : 'Ctrl Shift H'}</Kbd>
      </div>
      {visits.length === 0 && <div className="gs-empty">Pages you open will show here.</div>}
      {mode === 'list' && recentVisits(visits).slice(0, 10).map((visit) => (
        <button type="button" className="gs-row" key={visit.at} onClick={() => go(visit)}>
          <VisitIcon visit={visit} />
          <VisitText visit={visit} />
          <time>{ago(visit.at)}</time>
        </button>
      ))}
      {mode === 'path' && path.map((visit, i) => (
        <React.Fragment key={visit.at}>
          {i > 0 && (
            <div className={`gs-hop ${visit.via ? 'rel' : ''}`}><span>{visit.via || 'opened'}</span></div>
          )}
          <button type="button" className="gs-row" onClick={() => go(visit)}>
            <VisitIcon visit={visit} />
            <VisitText visit={visit} />
            <time>{ago(visit.at)}</time>
          </button>
        </React.Fragment>
      ))}
      <div className="gs-history-foot">
        {mode === 'list' && <Button size="sm" priority="tertiary" onClick={clearVisits}>Clear history</Button>}
        {mode === 'path' && !saved && (
          <Button size="sm" priority="secondary" disabled={entities.length === 0} onClick={saveTrail}>Save as investigation</Button>
        )}
        {saved && (
          <Button
            size="sm"
            priority="secondary"
            onClick={() => {
              navigate(`/dashboard/workspaces/investigations/${saved}`);
              onClose();
            }}
          >Open the investigation
          </Button>
        )}
      </div>
    </div>
  );
};

export default HistoryPanel;
