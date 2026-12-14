import { useGraphContext } from '../../../../../components/graph/GraphContext';
import useGraphInteractions from '../../../../../components/graph/utils/useGraphInteractions';

// Opens the graph's expand on drawn entities only: never links, hidden ones, or relationships drawn as nodes
const useOpenGraphExpand = () => {
  const { graphData } = useGraphContext();
  const { setSelectedNodes, setSelectedLinks, setIsExpandOpen, isNodeShown } = useGraphInteractions();
  const shownNodes = (graphData?.nodes ?? []).filter((node) => isNodeShown(node) && !node.parent_types.includes('basic-relationship'));
  const shownIds = new Set(shownNodes.map((node) => node.id));

  const isOnGraph = (ids: string[]) => ids.some((id) => shownIds.has(id));

  const openGraphExpand = (ids: string[], onOpen: () => void) => {
    setSelectedNodes(shownNodes.filter((node) => ids.includes(node.id)));
    setSelectedLinks([]);
    onOpen();
    setIsExpandOpen(true);
  };

  return { isOnGraph, openGraphExpand };
};

export default useOpenGraphExpand;
