import { logApp } from '../config/conf';

const VOLUME_WINDOW = 60 * 60 * 1000; // 1 hour
const VOLUME_WARNING_THRESHOLD = 1000;

interface TriggerWindow {
  name: string;
  start: number;
  sent: number;
  failed: number;
}

/**
 * Counts the notifications sent per trigger, to name the trigger that floods its recipients.
 * A trigger below the threshold never logs anything.
 */
export const createTriggerVolumeMonitor = () => {
  const windows = new Map<string, TriggerWindow>();

  const context = (triggerId: string, window: TriggerWindow) => ({ manager: 'PUBLISHER_MANAGER', triggerId, trigger_name: window.name });

  // Closes the elapsed windows
  const flush = () => {
    windows.forEach((window, triggerId) => {
      if (Date.now() - window.start >= VOLUME_WINDOW) {
        if (window.sent > VOLUME_WARNING_THRESHOLD) {
          logApp.warn('[OPENCTI-MODULE] Publisher manager trigger high volume summary', { ...context(triggerId, window), notifications_count: window.sent, failed_count: window.failed });
        }
        windows.delete(triggerId);
      }
    });
  };

  // Returns the function to call if this send fails
  const recordSend = ({ id, name }: { id: string; name: string }) => {
    const current = windows.get(id);
    if (current && Date.now() - current.start >= VOLUME_WINDOW) flush();
    const window = windows.get(id) ?? { name, start: Date.now(), sent: 0, failed: 0 };
    windows.set(id, window);
    window.sent += 1;
    if (window.sent === VOLUME_WARNING_THRESHOLD + 1) {
      logApp.warn('[OPENCTI-MODULE] Publisher manager trigger is sending an unusual number of notifications', { ...context(id, window), notifications_count: window.sent });
    }
    return () => {
      window.failed += 1;
    };
  };

  return { recordSend, flush };
};
