import { HeaderGroup, Icon, IconButton, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import React, { CSSProperties, ReactElement, useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate, useNavigationType } from 'react-router';
import useAI from '../../../utils/hooks/useAI';
import useAuth from '../../../utils/hooks/useAuth';
import useEnterpriseEdition from '../../../utils/hooks/useEnterpriseEdition';
import useSearchShortcut from '../../../utils/hooks/useSearchShortcut';
import { fetchAgentsForIntent } from '../../../utils/ai/agentApi';
import { IS_MAC, isEditable, isOverlayOpen } from '../../../utils/keyboard';
import { matchesSearchShortcut } from '../../../utils/searchShortcut';
import { useChatbot } from '../chatbox/ChatbotContext';
import { NLQ_INTENT } from '../common/ai/AINLQ';
import { allMenuEntries } from '../nav/menuEntries';
import CommandPalette, { PaletteLevel } from './CommandPalette';
import { entityQuery } from './globalSearchQueries';
import { Kbd, toRef, useLatest, useSearchQuery } from './globalSearchKit';
import HistoryPanel from './HistoryPanel';
import { openHistoryOf, recordVisit } from './visitHistory';
import type { globalSearchQueriesEntityQuery } from './__generated__/globalSearchQueriesEntityQuery.graphql';

const ENTITY_ID = /\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/|$)/;
const MAX_INDEX_KEY = 'navigation-history-max-index';
const SEQUENCE_DELAY = 900;
const historyIndex = () => (window.history.state?.idx as number | undefined) ?? 0;

/** Menu label of a page that is not about one entity. */
const pageLabelOf = (pathname: string) => {
  const entry = allMenuEntries
    .filter(({ path }) => pathname === path || pathname.startsWith(`${path}/`))
    .sort((a, b) => b.path.length - a.path.length)[0];
  return entry && (entry.path !== '/dashboard' || pathname === '/dashboard') ? entry.label : undefined;
};

const Control = ({ label, icon, onClick, disabled }: { label: string; icon: ReactElement; onClick: () => void; disabled?: boolean }) => (
  <Tooltip>
    <TooltipTrigger asChild>
      <IconButton priority="tertiary" aria-label={label} icon={icon} onClick={onClick} disabled={disabled} />
    </TooltipTrigger>
    <TooltipContent>{label}</TooltipContent>
  </Tooltip>
);

interface GlobalSearchProps {
  /** Keyword of the results on screen, if any. */
  keyword: string;
  /** Turns a question into filters, then opens the filtered results. */
  onAskAI: (question: string, agentSlug?: string) => void;
  asking: boolean;
  /** Size of the search in the bar. */
  style: CSSProperties;
}

/** The top bar search as a command palette, with back, forward and the navigation history on its left. */
const GlobalSearch = ({ keyword, onAskAI, asking, style }: GlobalSearchProps) => {
  const location = useLocation();
  const navigate = useNavigate();
  const navigationType = useNavigationType();
  const { me } = useAuth();
  const [palette, setPalette] = useState<PaletteLevel | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [maxIndex, setMaxIndex] = useState(() => Number(sessionStorage.getItem(MAX_INDEX_KEY) ?? 0));

  const entityId = location.pathname.match(ENTITY_ID)?.[1];
  const { data, loading } = useSearchQuery<globalSearchQueriesEntityQuery>(entityQuery, { id: entityId ?? '' }, { skip: !entityId });
  const loaded = data?.stixCoreObject?.id === entityId ? data : null;
  const current = useMemo(() => (entityId ? toRef(loaded?.stixCoreObject) : null), [entityId, loaded]);

  // Browser history position: React Router numbers the entries, a push drops what was ahead.
  useEffect(() => {
    const index = historyIndex();
    const next = navigationType === 'PUSH' ? index : Math.max(index, maxIndex);
    setMaxIndex(next);
    sessionStorage.setItem(MAX_INDEX_KEY, String(next));
  }, [location.key]);

  // Visits: an entity is recorded once its name is known, a page right away.
  useEffect(() => {
    openHistoryOf(me.id);
    if (entityId && !current && loading) return;
    const path = `${location.pathname}${location.search}`;
    if (current) {
      recordVisit({ key: location.key, path, name: current.name, type: current.type, entityId: current.id });
      return;
    }
    const label = pageLabelOf(location.pathname);
    if (label && !entityId) recordVisit({ key: location.key, path, name: label, type: 'page' });
  }, [me.id, location.key, current?.id, loading]);

  const shortcut = useSearchShortcut();
  const state = useLatest({ current, palette, shortcut });
  useEffect(() => {
    let sequence = '';
    let sequenceTimer: ReturnType<typeof setTimeout>;
    const onKeyDown = (event: KeyboardEvent) => {
      const key = event.key.toLowerCase();
      const command = event.metaKey || event.ctrlKey;
      if (command && !event.altKey && !event.shiftKey && key === 'k') {
        event.preventDefault();
        setHistoryOpen(false);
        if (state.current.palette) setPalette(null);
        else if (!isOverlayOpen()) setPalette('root');
        return;
      }
      if (command && event.shiftKey && key === 'h') {
        event.preventDefault();
        setHistoryOpen((open) => !open);
        return;
      }
      if (event.defaultPrevented || isEditable(event.target) || isOverlayOpen() || state.current.palette) return;
      if (state.current.shortcut && matchesSearchShortcut(event, state.current.shortcut)) {
        event.preventDefault();
        setPalette('root');
        return;
      }
      if (command || event.altKey) return;
      // Two key sequences: C creates, A acts on the entity on screen.
      clearTimeout(sequenceTimer);
      const combo = sequence + key;
      sequence = '';
      const hasEntity = !!state.current.current;
      const levels: Record<string, PaletteLevel | undefined> = {
        cr: 'report',
        cc: 'case',
        cd: 'dashboard',
        ar: hasEntity ? 'report-target' : undefined,
      };
      const level = levels[combo];
      if (level) {
        event.preventDefault();
        setPalette(level);
      } else if (key === 'c' || (key === 'a' && hasEntity)) {
        sequence = key;
        sequenceTimer = setTimeout(() => {
          sequence = '';
        }, SEQUENCE_DELAY);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      clearTimeout(sequenceTimer);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const isEnterpriseEdition = useEnterpriseEdition();
  const { enabled, configured, fullyActive } = useAI();
  const withAgents = useChatbot().xtmOneConfigured === true;
  const canAsk = isEnterpriseEdition && enabled && configured && (!withAgents || fullyActive);
  const ask = async (question: string) => {
    const [agent] = withAgents ? await fetchAgentsForIntent(NLQ_INTENT) : [];
    onAskAI(question, agent?.slug);
  };

  const index = historyIndex();
  return (
    <>
      <div className="gs-controls">
        <Control label="Go back" icon={<Icon name="arrow-left" size={16} />} onClick={() => navigate(-1)} disabled={index <= 0} />
        <Control label="Go forward" icon={<Icon name="arrow-right" size={16} />} onClick={() => navigate(1)} disabled={index >= maxIndex} />
        <span data-gs-history-toggle>
          <Control
            label={`Navigation history (${IS_MAC ? '⌘' : 'Ctrl'} Shift H)`}
            icon={<Icon name="history" size={16} />}
            onClick={() => setHistoryOpen((open) => !open)}
          />
        </span>
        {historyOpen && <HistoryPanel onClose={() => setHistoryOpen(false)} />}
      </div>
      <HeaderGroup grow="unbounded" style={style}>
        {palette ? (
          <CommandPalette
            key={palette}
            mode={palette}
            keyword={keyword}
            current={current}
            onClose={() => setPalette(null)}
            onAskAI={canAsk ? ask : undefined}
          />
        ) : (
          <button type="button" className="gs-search" onClick={() => setPalette('root')}>
            <Icon name="search" size={16} />
            <span className={keyword ? 'filled' : undefined}>{asking ? 'Asking AI...' : keyword || 'Search or jump to...'}</span>
            <Kbd>{IS_MAC ? '⌘ K' : 'Ctrl K'}</Kbd>
          </button>
        )}
      </HeaderGroup>
    </>
  );
};

export default GlobalSearch;
