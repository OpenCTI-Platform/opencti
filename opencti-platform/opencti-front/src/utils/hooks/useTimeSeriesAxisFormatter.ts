import { useCallback } from 'react';
import { useIntl } from 'react-intl';
import { isNone, useDateDisplay } from '../../components/i18n';
import { formatAxisDay } from '../dateDisplayFormat';
import { EMPTY_VALUE } from '../String';

export type TimeSeriesAxisFormatter = (date: string | number | Date | null | undefined) => string;

// Months and years are written in the language; days follow the date format of the user.
const axisFormatOptions = (interval?: string | null): Intl.DateTimeFormatOptions | undefined => {
  if (interval === 'month' || interval === 'quarter') {
    return { month: 'long', year: 'numeric' };
  }
  if (interval === 'year') {
    return { year: 'numeric' };
  }
  return undefined;
};

/**
 * Labels a time series axis in UTC.
 *
 * The platform emits bucket starts as UTC instants, because Elasticsearch aggregates
 * on UTC calendar boundaries. Labelling them in the browser time zone would slide the
 * whole axis by one bucket for every reader whose offset differs from UTC, hiding the
 * last completed period. See https://github.com/OpenCTI-Platform/opencti/issues/12150
 */
const useTimeSeriesAxisFormatter = (interval?: string | null): TimeSeriesAxisFormatter => {
  const intl = useIntl();
  const dateDisplay = useDateDisplay();
  return useCallback((date) => {
    if (date === null || date === undefined || isNone(date)) {
      return EMPTY_VALUE;
    }
    const options = axisFormatOptions(interval);
    if (!options) return formatAxisDay(intl, date, dateDisplay);
    return intl.formatDate(date, { ...options, timeZone: 'UTC' });
  }, [intl, interval, dateDisplay]);
};

export default useTimeSeriesAxisFormatter;
