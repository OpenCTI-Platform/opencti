import type { UsageEvent } from '../../generated/graphql';
import { addUiUsageEventCount } from '../../manager/telemetryManager';

/**
 * Count one UI usage event reported by the browser.
 *
 * The GraphQL enum already rejects any value outside the catalogue, so nothing
 * is validated here. The increment is fire and forget: a Redis failure is
 * logged by the helper and never reaches the caller.
 */
export const trackUsageEvent = (event: UsageEvent): boolean => {
  addUiUsageEventCount(event);
  return true;
};
