import { useContext } from 'react';
import { UserContext } from './useAuth';
import { type DateFormat, DEFAULT_DATE_DISPLAY, type TimeFormat } from '../dateDisplay';

/** Variables of a query reading history or activity messages, which the server writes when they are read. */
export interface HistoryFormatting {
  tz: string;
  locale: string;
  unit_system: string;
  date_format: DateFormat;
  time_format: TimeFormat;
}

/**
 * The time zone, language, unit system and date display the server writes the history and activity messages with,
 * so that their dates and measures read as everywhere else in the user's interface. Every query reading these messages takes them.
 * Read from the user context without requiring a logged-in user, as shared components (dashboards) use it too:
 * outside a session, the context gives its defaults.
 */
const useHistoryFormatting = (): HistoryFormatting => {
  const { tz, locale, unitSystem, dateDisplay = DEFAULT_DATE_DISPLAY } = useContext(UserContext);
  return { tz, locale, unit_system: unitSystem, date_format: dateDisplay.dateFormat, time_format: dateDisplay.timeFormat };
};

export default useHistoryFormatting;
