import { useCallback, useEffect, useRef } from 'react';
import { commitMutation, graphql } from 'react-relay';
import type { UsageEvent } from './__generated__/useTrackUsageMutation.graphql';
import type { useTrackUsageMutation } from './__generated__/useTrackUsageMutation.graphql';
import { environment } from '../../relay/environment';

const trackUsageMutation = graphql`
  mutation useTrackUsageMutation($event: UsageEvent!) {
    trackUsage(event: $event)
  }
`;

/**
 * Report a UI usage event to the platform telemetry.
 *
 * Calls Relay's own commitMutation rather than useApiMutation on purpose: the
 * app wrapper notifies the user when a mutation fails, and a telemetry call
 * must stay invisible. onError is empty for the same reason. The event is lost
 * on failure, which is the accepted behaviour for an adoption counter.
 */
const useTrackUsage = () => {
  return useCallback((event: UsageEvent) => {
    commitMutation<useTrackUsageMutation>(environment, {
      mutation: trackUsageMutation,
      variables: { event },
      onCompleted: () => {},
      onError: () => {},
    });
  }, []);
};

/**
 * Report a usage event once per mount.
 *
 * The ref guard also covers React StrictMode, whose double-invoked effects
 * would otherwise count every mount twice in development.
 */
export const useTrackUsageOnMount = (event: UsageEvent) => {
  const trackUsage = useTrackUsage();
  const alreadySent = useRef(false);
  useEffect(() => {
    if (alreadySent.current) {
      return;
    }
    alreadySent.current = true;
    trackUsage(event);
  }, [event, trackUsage]);
};

export default useTrackUsage;
