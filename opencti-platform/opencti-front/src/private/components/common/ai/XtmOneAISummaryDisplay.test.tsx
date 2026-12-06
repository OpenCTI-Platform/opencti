import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { DateDisplay, DEFAULT_DATE_DISPLAY } from '../../../../utils/dateDisplay';
import XtmOneAISummaryDisplay from './XtmOneAISummaryDisplay';

// Built in local time, as dates are displayed in the time zone of the browser.
const generatedAt = new Date(2024, 1, 6, 15, 32, 7).toISOString();

const renderSummary = (dateDisplay: DateDisplay) => testRender(
  <XtmOneAISummaryDisplay
    disclaimerText="Disclaimer"
    noAgent={false}
    loading={false}
    content="<p>Summary</p>"
    generatedAt={generatedAt}
    onRetry={() => {}}
  />,
  { userContext: { ...createMockUserContext(), dateDisplay } },
);

describe('XtmOneAISummaryDisplay', () => {
  it('writes the generation date as a long date with seconds by default', () => {
    renderSummary(DEFAULT_DATE_DISPLAY);
    expect(screen.getByText(/Generated on February 6, 2024 at 3:32:07\sPM\./)).toBeInTheDocument();
  });

  it('writes the generation date with the chosen date and time formats', () => {
    renderSummary({ dateFormat: 'dmy_slash', timeFormat: 'minutes' });
    expect(screen.getByText('Generated on 06/02/2024 15:32.')).toBeInTheDocument();
  });
});
