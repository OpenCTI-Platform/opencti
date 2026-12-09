import { beforeEach, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsAuthUser, queryAsUserWithSuccess, queryUnauthenticatedIsExpectedForbidden } from '../../../utils/testQueryHelper';
import { buildStandardUser, USER_PARTICIPATE } from '../../../utils/testQuery';
import { redisClearTelemetryGauge, redisGetTelemetry } from '../../../../src/database/redis';
import { TELEMETRY_UI_USAGE_EVENT_PREFIX } from '../../../../src/manager/telemetryManager';
import { UsageEvent } from '../../../../src/generated/graphql';

const TRACK_USAGE_MUTATION = gql`
  mutation TrackUsageTest($event: UsageEvent!) {
    trackUsage(event: $event)
  }
`;

const keyOf = (event: UsageEvent) => `${TELEMETRY_UI_USAGE_EVENT_PREFIX}${event}`;

const readAllCounters = async () => {
  const counters: Record<string, number> = {};
  for (const event of Object.values(UsageEvent)) {
    counters[event] = await redisGetTelemetry(keyOf(event));
  }
  return counters;
};

describe('Usage telemetry resolver', () => {
  beforeEach(async () => {
    // Other tests of the suite may have fed these counters.
    for (const event of Object.values(UsageEvent)) {
      await redisClearTelemetryGauge(keyOf(event));
    }
  });

  it('should count exactly one event and leave the other counters untouched', async () => {
    const result = await queryAsAdminWithSuccess({
      query: TRACK_USAGE_MUTATION,
      variables: { event: UsageEvent.InvestigationMatrixViewed },
    });
    expect(result.data?.trackUsage).toBe(true);

    const counters = await readAllCounters();
    expect(counters[UsageEvent.InvestigationMatrixViewed]).toBe(1);
    expect(counters[UsageEvent.InvestigationOpened]).toBe(0);
    expect(counters[UsageEvent.InvestigationHeatmapEnabled]).toBe(0);
  });

  it('should count each event on its own counter', async () => {
    for (const event of Object.values(UsageEvent)) {
      await queryAsAdminWithSuccess({ query: TRACK_USAGE_MUTATION, variables: { event } });
    }

    const counters = await readAllCounters();
    for (const event of Object.values(UsageEvent)) {
      expect(counters[event]).toBe(1);
    }
  });

  it('should add up repeated calls of the same event', async () => {
    await queryAsAdminWithSuccess({ query: TRACK_USAGE_MUTATION, variables: { event: UsageEvent.InvestigationOpened } });
    await queryAsAdminWithSuccess({ query: TRACK_USAGE_MUTATION, variables: { event: UsageEvent.InvestigationOpened } });

    const counters = await readAllCounters();
    expect(counters[UsageEvent.InvestigationOpened]).toBe(2);
  });

  it('should accept a user without any capability', async () => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
      query: TRACK_USAGE_MUTATION,
      variables: { event: UsageEvent.InvestigationHeatmapEnabled },
    });
    expect(result.data?.trackUsage).toBe(true);

    const counters = await readAllCounters();
    expect(counters[UsageEvent.InvestigationHeatmapEnabled]).toBe(1);
  });

  it('should accept an authenticated user holding no capability at all', async () => {
    // USER_PARTICIPATE above carries the capabilities of its group, so it would still
    // pass if the mutation asked for one of them. A built user holds none.
    const withoutAnyCapability = { ...buildStandardUser([], [], []), capabilitiesInDraft: [] };
    const result = await queryAsAuthUser(withoutAnyCapability, {
      query: TRACK_USAGE_MUTATION,
      variables: { event: UsageEvent.InvestigationMatrixViewed },
    });
    expect(result.errors).toBeUndefined();
    expect(result.data?.trackUsage).toBe(true);

    const counters = await readAllCounters();
    expect(counters[UsageEvent.InvestigationMatrixViewed]).toBe(1);
  });

  it('should reject an unauthenticated caller', async () => {
    await queryUnauthenticatedIsExpectedForbidden({
      query: TRACK_USAGE_MUTATION,
      variables: { event: UsageEvent.InvestigationOpened },
    });

    const counters = await readAllCounters();
    expect(counters[UsageEvent.InvestigationOpened]).toBe(0);
  });

  it('should reject an event outside the catalogue', async () => {
    // The enum is what bounds the Redis key space and the metric cardinality.
    const result = await queryAsAdmin({
      query: TRACK_USAGE_MUTATION,
      variables: { event: 'SOMETHING_ELSE' },
    });
    expect(result.errors).toBeDefined();

    const counters = await readAllCounters();
    for (const event of Object.values(UsageEvent)) {
      expect(counters[event]).toBe(0);
    }
  });
});
