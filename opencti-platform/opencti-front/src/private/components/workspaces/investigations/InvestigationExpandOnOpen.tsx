import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useFormatter } from '../../../../components/i18n';
import { useGraphContext } from '../../../../components/graph/GraphContext';
import useGraphExpansion from '../../../../components/graph/utils/useGraphExpansion';
import useGraphInteractions from '../../../../components/graph/utils/useGraphInteractions';
import { ObjectToParse } from '../../../../components/graph/utils/useGraphParser';
import { MESSAGING$ } from '../../../../relay/environment';

export interface InvestigationExpandNeighbors {
  // The elements the neighbors are searched around.
  sourceIds: string[];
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
  const { setLinearProgress } = useGraphInteractions();
  const { expand } = useGraphExpansion(onExpand);
  const requested = (location.state as InvestigationLocationState | null)?.expandNeighbors;
  // The graph stays mounted across Graph/Matrix switches, but each view has its own history entry.
  const pending = useRef(requested);
  // From the opening, not from the expansion: leaving while the objects load loses the neighbors too.
  const [unfinished, setUnfinished] = useState(!!requested);
  const unfinishedRef = useRef(unfinished);
  // The graph takes the loaded objects one render later: an expansion leaves out the ones it knows.
  const ready = !!objects && rawObjects === objects;

  useEffect(() => {
    if (!pending.current) return;
    // Keeps the toolbar's Expand disabled until this expansion is over.
    setLinearProgress(true);
    // Consume the original entry before a view switch can leave it in the Back stack.
    navigate({ pathname: location.pathname, search: location.search, hash: location.hash }, { replace: true, state: null });
  }, []);

  useEffect(() => {
    const neighbors = pending.current;
    if (!neighbors || !ready) return;
    pending.current = undefined;
    const finish = () => {
      unfinishedRef.current = false;
      setUnfinished(false);
    };
    if (readOnly) {
      setLinearProgress(false);
      finish();
      return;
    }
    expand(neighbors.sourceIds, neighbors.entityTypes, neighbors.relationshipTypes).finally(finish);
  }, [ready, readOnly, expand]);

  // Leaving the page asks first; leaving the investigation inside the platform stops the expansion and says so.
  useEffect(() => {
    if (!unfinished) return undefined;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [unfinished]);

  useEffect(() => () => {
    if (unfinishedRef.current) {
      MESSAGING$.notifyWarning(t_i18n('The neighbors were not added: the investigation was left before the end'));
    }
  }, []);

  return null;
};

export default InvestigationExpandOnOpen;
