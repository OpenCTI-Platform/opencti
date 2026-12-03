import { useContext } from 'react';
import { UserContext } from './useAuth';

/** Variables of a query reading history or activity messages, which the server writes when they are read. */
export interface HistoryFormatting {
  tz: string;
  locale: string;
  unit_system: string;
}

/**
 * The time zone, language and unit system the server writes the history and activity messages with, so that their
 * dates and measures read as everywhere else in the user's interface. Every query reading these messages takes them.
 * Read from the user context without requiring a logged-in user, as shared components (dashboards) use it too:
 * outside a session, the context gives its defaults.
 */
const useHistoryFormatting = (): HistoryFormatting => {
  const { tz, locale, unitSystem } = useContext(UserContext);
  return { tz, locale, unit_system: unitSystem };
};

export default useHistoryFormatting;
