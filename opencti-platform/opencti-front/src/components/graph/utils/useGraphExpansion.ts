import { useEffect, useRef } from 'react';
import { useFormatter } from '../../i18n';
import { MESSAGING$ } from '../../../relay/environment';
import { RelayError } from '../../../relay/relayTypes';
import { useGraphContext } from '../GraphContext';
import useGraphInteractions from './useGraphInteractions';
import { ObjectToParse } from './useGraphParser';
import { EXPANSION_MAX_ELEMENTS, fetchNeighbors } from './graphExpansion';

// Resolves with false when the expansion failed, which is already notified, or the graph was left.
const useGraphExpansion = (onExpand?: (newObjects: ObjectToParse[], signal?: AbortSignal) => void | Promise<void>) => {
  const { t_i18n } = useFormatter();
  const { rawObjects, setExpandProgress } = useGraphContext();
  const { setLinearProgress } = useGraphInteractions();
  const controller = useRef<AbortController>(undefined);

  // Leaving the graph stops its expansion: nothing gets added to a graph the user left.
  useEffect(() => () => controller.current?.abort(), []);

  const expand = async (
    sourceIds: string[],
    entityTypes: string[],
    relationshipTypes: string[],
  ): Promise<boolean> => {
    // A new expansion replaces the one still running, which then stops before saving and says nothing.
    controller.current?.abort();
    controller.current = new AbortController();
    const { signal } = controller.current;
    setLinearProgress(true);
    setExpandProgress(0);
    try {
      const { elements, truncated } = await fetchNeighbors({
        sourceIds,
        entityTypes,
        relationshipTypes,
        knownIds: rawObjects.map((o) => o.id),
        onProgress: (percent) => setExpandProgress(Math.floor(percent)),
        signal,
      });
      if (signal.aborted) {
        return false;
      }
      if (elements.length === 0) {
        MESSAGING$.notifySuccess(t_i18n('No new neighbors to add'));
        return true;
      }
      await onExpand?.(elements, signal);
      // The graph was left while it updated: no message on the next page.
      if (signal.aborted) {
        return false;
      }
      if (truncated) {
        MESSAGING$.notifyWarning(t_i18n(
          'Neighbors added up to the limit of {limit, number} elements: select fewer entities or types to see the others',
          { values: { limit: EXPANSION_MAX_ELEMENTS } },
        ));
      } else {
        MESSAGING$.notifySuccess(t_i18n('All neighbors have been added'));
      }
      return true;
    } catch (error) {
      if (!signal.aborted) {
        const firstError = (error as Partial<RelayError> | undefined)?.res?.errors?.[0];
        const reason = firstError?.data?.reason ?? firstError?.message;
        MESSAGING$.notifyError(reason
          ? t_i18n('Adding neighbors failed: {reason}', { values: { reason } })
          : t_i18n('Adding neighbors failed'));
      }
      return false;
    } finally {
      if (!signal.aborted) {
        setExpandProgress(undefined);
        setLinearProgress(false);
      }
    }
  };

  return { expand };
};

export default useGraphExpansion;
