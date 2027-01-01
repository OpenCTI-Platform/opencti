import { useEffect } from 'react';
import { useGraphContext } from '../../../../components/graph/GraphContext';
import useGraphExpansion from '../../../../components/graph/utils/useGraphExpansion';
import useGraphInteractions from '../../../../components/graph/utils/useGraphInteractions';
import { ObjectToParse } from '../../../../components/graph/utils/useGraphParser';
import { useInvestigationNeighborsRequest } from './InvestigationNeighborsRequest';

interface InvestigationExpandOnOpenProps {
  // Every object of the investigation, once all its pages are loaded.
  objects?: ObjectToParse[];
  onExpand: (newObjects: ObjectToParse[], signal?: AbortSignal) => Promise<void>;
}

// Adds the neighbors chosen when the investigation was started, once all its objects are in the graph.
const InvestigationExpandOnOpen = ({ objects, onExpand }: InvestigationExpandOnOpenProps) => {
  const { rawObjects, readOnly } = useGraphContext();
  const { setLinearProgress } = useGraphInteractions();
  const { pending, save, finish } = useInvestigationNeighborsRequest();
  const { expand } = useGraphExpansion((newObjects, signal) => {
    save.current = onExpand(newObjects, signal);
    return save.current;
  });
  // The graph takes the loaded objects one render later: an expansion leaves out the ones it knows.
  const ready = !!objects && rawObjects === objects;

  useEffect(() => {
    // Keeps the toolbar's Expand disabled until this expansion is over.
    if (pending.current) setLinearProgress(true);
  }, []);

  useEffect(() => {
    const neighbors = pending.current;
    if (!neighbors || !ready) return;
    pending.current = undefined;
    if (readOnly) {
      setLinearProgress(false);
      finish();
      return;
    }
    expand(neighbors.sourceIds, neighbors.entityTypes, neighbors.relationshipTypes).finally(finish);
  }, [ready, readOnly, expand]);

  return null;
};

export default InvestigationExpandOnOpen;
