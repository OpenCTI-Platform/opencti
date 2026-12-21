/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import React from 'react';
import { act } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import { TEN_SECONDS } from '../../../../utils/Time';
import PirOverviewDetails from './PirOverviewDetails';
import type { PirOverviewDetailsFragment$data, PirOverviewDetailsFragment$key } from './__generated__/PirOverviewDetailsFragment.graphql';
import type { PirOverviewDetailsRedisFragment$key } from './__generated__/PirOverviewDetailsRedisFragment.graphql';
import type { PirRescanData } from './PirOverviewRescan';

vi.mock('react-relay', async (importOriginal) => ({
  ...await importOriginal<typeof import('react-relay')>(),
  useFragment: (_fragment: unknown, data: unknown) => data,
}));

const STREAM_EVENT_ID = '1765360800000-0';

/**
 * Build the details of a PIR whose rescan has a status.
 *
 * @param status The status of the rescan.
 * @returns The details, as the fragment gives them.
 */
const buildPir = (status: PirRescanData['status']) => ({
  id: 'pir-1',
  description: 'A PIR',
  pir_rescan_days: 30,
  created_at: '2026-12-10T10:00:00.000Z',
  lastEventId: STREAM_EVENT_ID,
  creators: [],
  pir_filters: JSON.stringify({
    mode: 'and',
    filters: [],
    filterGroups: [],
  }),
  pir_criteria: [],
  queue_messages: 0,
  pir_rescan: {
    status,
    step: 0,
    step_count: 2,
    checked: 10,
    flagged: 1,
    unflagged: 0,
    refreshed: 0,
    ended_at: status === 'COMPLETED' ? '2026-12-10T11:00:00.000Z' : null,
    error: null,
  },
}) as unknown as PirOverviewDetailsFragment$data;

/**
 * Render the details of a PIR and give the refreshes of its details fetched so far.
 *
 * @param status The status of the rescan.
 * @returns A function giving the refresh operations fetched so far.
 */
const renderDetails = (status: PirRescanData['status']) => {
  const { relayEnv } = testRender(
    <PirOverviewDetails
      data={buildPir(status) as unknown as PirOverviewDetailsFragment$key}
      dataStream={{ redisStreamInfo: { lastEventId: STREAM_EVENT_ID } } as unknown as PirOverviewDetailsRedisFragment$key}
    />,
  );

  return () => relayEnv.mock.getAllOperations()
    .filter((operation) => operation.request.node.params.name === 'PirOverviewDetailsRefreshQuery');
};

describe('Component: PirOverviewDetails', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each<PirRescanData['status']>(['PENDING', 'RUNNING', 'FAILED'])('fetches the details again every ten seconds while the rescan is %s', (status) => {
    const refreshes = renderDetails(status);
    expect(refreshes()).toHaveLength(0);

    act(() => {
      vi.advanceTimersByTime(TEN_SECONDS);
    });

    expect(refreshes()).toHaveLength(1);
    expect(refreshes()[0].request.variables).toEqual({ id: 'pir-1' });
  });

  it('does not fetch the details again once the rescan is completed', () => {
    const refreshes = renderDetails('COMPLETED');

    act(() => {
      vi.advanceTimersByTime(3 * TEN_SECONDS);
    });

    expect(refreshes()).toHaveLength(0);
  });
});
