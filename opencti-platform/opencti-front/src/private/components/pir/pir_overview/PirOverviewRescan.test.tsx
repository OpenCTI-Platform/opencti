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

import { describe, expect, it } from 'vitest';
import React from 'react';
import { screen } from '@testing-library/react';
import { IntlProvider } from 'react-intl';
import userEvent from '@testing-library/user-event';
import testRender from '../../../../utils/tests/test-render';
import PirOverviewRescan, { PirRescanData } from './PirOverviewRescan';

/**
 * Build the rescan state shown by the component: a running scan at its second step of four, with counters.
 *
 * @param overrides The fields that differ.
 * @returns The rescan state.
 */
const buildRescan = (overrides: Partial<PirRescanData>): PirRescanData => ({
  status: 'RUNNING',
  step: 1,
  step_count: 4,
  checked: 45210,
  flagged: 12,
  unflagged: 3,
  refreshed: 7,
  ended_at: null,
  error: null,
  ...overrides,
});

describe('Component: PirOverviewRescan', () => {
  it('renders the step and the checked count of a running rescan', () => {
    testRender(<PirOverviewRescan rescan={buildRescan({})} />);
    expect(screen.getByText('RUNNING step 2 of 4 · 45,210 checked')).toBeDefined();
  });

  it('renders the step alone while the step count is not known yet', () => {
    testRender(<PirOverviewRescan rescan={buildRescan({ step: 0, step_count: 0, checked: 0 })} />);
    expect(screen.getByText('RUNNING step 1 · 0 checked')).toBeDefined();
  });

  it('translates the label of a running rescan as one message, its parts in the order of the language', () => {
    // A translation putting the parts in another order than in English.
    const messages = { 'RUNNING step {n} of {m} · {checked} checked': '{checked} checked, step {n}/{m}: RUNNING' };
    testRender(
      <IntlProvider
        locale="en"
        messages={messages}
      >
        <PirOverviewRescan rescan={buildRescan({})} />
      </IntlProvider>,
    );
    expect(screen.getByText('45,210 checked, step 2/4: RUNNING')).toBeDefined();
  });

  it('never renders a step above the step count', () => {
    testRender(<PirOverviewRescan rescan={buildRescan({ step: 4, step_count: 4 })} />);
    expect(screen.getByText('RUNNING step 4 of 4 · 45,210 checked')).toBeDefined();
  });

  it('renders a failed rescan as critical, without its error in the tooltip', async () => {
    testRender(
      <PirOverviewRescan
        rescan={buildRescan({
          status: 'FAILED',
          error: 'Search engine down',
        })}
      />,
    );
    const label = screen.getByText('FAILED');
    // The chip is the parent of its label, painted with the error feedback colour of the critical severity.
    expect(label.parentElement?.className).toMatch(/feedback-error/);

    await userEvent.hover(label);

    // The tooltip shows the counters only: the error of the scan is kept for the logs.
    expect(await screen.findByText(/Flagged: 12/)).toBeDefined();
    expect(screen.queryByText(/Search engine down/)).toBeNull();
  });

  it('renders the end date of a completed rescan', () => {
    testRender(
      <PirOverviewRescan
        rescan={buildRescan({
          status: 'COMPLETED',
          ended_at: '2026-12-10T10:00:00.000Z',
        })}
      />,
    );
    expect(screen.getByText(/^COMPLETED · /)).toBeDefined();
  });

  it('renders no rescan line without a rescan state', () => {
    testRender(<PirOverviewRescan rescan={null} />);
    expect(screen.queryByText(/Rescan/)).toBeNull();
  });

  it('renders the status of a pending rescan', () => {
    testRender(<PirOverviewRescan rescan={buildRescan({ status: 'PENDING' })} />);
    expect(screen.getByText('PENDING')).toBeDefined();
  });
});
