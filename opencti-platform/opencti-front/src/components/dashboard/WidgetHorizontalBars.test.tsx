import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import * as Charts from '../../utils/Charts';
import testRender, { createMockUserContext } from '../../utils/tests/test-render';
import WidgetHorizontalBars from './WidgetHorizontalBars';
import { DateDisplay, DEFAULT_DATE_DISPLAY } from '../../utils/dateDisplay';

vi.mock('@components/common/charts/Chart', () => ({
  default: () => <div />,
}));

// The labels of the bars, as the chart writes them: the fourth argument of the chart options.
const barLabel = (dateDisplay: DateDisplay) => {
  const chartOptions = vi.spyOn(Charts, 'horizontalBarsChartOptions');
  testRender(<WidgetHorizontalBars series={[]} />, { userContext: { ...createMockUserContext(), dateDisplay } });
  const label = chartOptions.mock.calls[0][3] as (value: string | number) => string;
  chartOptions.mockRestore();
  return label;
};

// A distribution on a date attribute labels its bars with ISO dates. Midday, so that the day is the same in every
// time zone of the browser.
const day = '2024-02-06T12:00:00.000Z';
const dayTimestamp = String(new Date(day).getTime());

describe('WidgetHorizontalBars', () => {
  it('writes the date of a bar as ISO 8601 by default', () => {
    expect(barLabel(DEFAULT_DATE_DISPLAY)(day)).toEqual('2024-02-06');
  });

  it('writes the date of a bar with the chosen date format', () => {
    expect(barLabel({ dateFormat: 'dmy_slash', timeFormat: 'auto' })(day)).toEqual('06/02/2024');
  });

  it('writes a timestamp label as a date', () => {
    expect(barLabel({ dateFormat: 'dmy_dot', timeFormat: 'auto' })(dayTimestamp)).toEqual('06.02.2024');
  });

  it('keeps the other labels, even when they start with a number', () => {
    expect(barLabel(DEFAULT_DATE_DISPLAY)('Malware')).toEqual('Malware');
    expect(barLabel(DEFAULT_DATE_DISPLAY)('2024 campaign')).toEqual('2024 campaign');
    expect(barLabel(DEFAULT_DATE_DISPLAY)('42')).toEqual('42');
  });
});
