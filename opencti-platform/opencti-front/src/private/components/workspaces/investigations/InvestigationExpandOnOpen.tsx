import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useFormatter } from '../../../../components/i18n';
import { useGraphContext } from '../../../../components/graph/GraphContext';
import useGraphExpansion from '../../../../components/graph/utils/useGraphExpansion';
import { ObjectToParse } from '../../../../components/graph/utils/useGraphParser';
import { MESSAGING$ } from '../../../../relay/environment';

export interface InvestigationExpandNeighbors {
  entityTypes: string[];
  relationshipTypes: string[];
}

export interface InvestigationLocationState {
  expandNeighbors?: InvestigationExpandNeighbors;
}

interface InvestigationExpandOnOpenProps {
  // Every object of the investigation, once all its pages are loaded.
  objects?: ObjectToParse[];
  onExpand: (newObjects: ObjectToParse[], signal?: AbortSignal) => Promise<void>;
}

// Adds the neighbors chosen when the investigation was started, once all its objects are in the graph.
const InvestigationExpandOnOpen = ({ objects, onExpand }: InvestigationExpandOnOpenProps) => {
  const { t_i18n } = useFormatter();
  const location = useLocation();
  const navigate = useNavigate();
  const { rawObjects, readOnly } = useGraphContext();
  const { expand } = useGraphExpansion(onExpand);
  const [running, setRunning] = useState(false);
  const runningRef = useRef(false);
  // The graph stays mounted across Graph/Matrix switches, but each view has its own history entry.
  const pending = useRef((location.state as InvestigationLocationState | null)?.expandNeighbors);
  // The graph takes the loaded objects one render later: their ids are known only then.
  const ready = !!objects && rawObjects === objects;

  useEffect(() => {
    if (!pending.current) return;
    // Consume the original entry before a view switch can leave it in the Back stack.
    navigate({ pathname: location.pathname, search: location.search, hash: location.hash }, { replace: true, state: null });
  }, []);

  useEffect(() => {
    const neighbors = pending.current;
    if (!neighbors || !ready) return;
    pending.current = undefined;
    if (readOnly) return;
    runningRef.current = true;
    setRunning(true);
    expand(rawObjects.map((o) => o.id), neighbors.entityTypes, neighbors.relationshipTypes).finally(() => {
      runningRef.current = false;
      setRunning(false);
    });
  }, [ready, readOnly, rawObjects, expand]);

  // Leaving the page asks first; leaving the investigation inside the platform stops the expansion and says so.
  useEffect(() => {
    if (!running) return undefined;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [running]);

  useEffect(() => () => {
    if (runningRef.current) {
      MESSAGING$.notifyWarning(t_i18n('Not all neighbors were added: the investigation was left before the end'));
    }
  }, []);

  return null;
};

export default InvestigationExpandOnOpen;
