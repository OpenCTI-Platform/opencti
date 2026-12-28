import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../src/config/conf';
import { createTriggerVolumeMonitor } from '../../../src/manager/publisherTriggerVolume';

const MINUTE = 60 * 1000;
const HIGH_VOLUME = '[OPENCTI-MODULE] Publisher manager trigger is sending an unusual number of notifications';
const SUMMARY = '[OPENCTI-MODULE] Publisher manager trigger high volume summary';
const trigger = { id: 'trigger-id', name: 'My trigger' };
const identity = { manager: 'PUBLISHER_MANAGER', triggerId: 'trigger-id', trigger_name: 'My trigger' };

describe('Publisher trigger volume monitor', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const send = (monitor: ReturnType<typeof createTriggerVolumeMonitor>, times: number) => (
    Array.from({ length: times }, () => monitor.recordSend(trigger))
  );

  it('stays silent up to 1000 notifications in 1 hour, even with failures', () => {
    const warn = vi.spyOn(logApp, 'warn');
    const monitor = createTriggerVolumeMonitor();

    send(monitor, 1000).forEach((recordFailure) => recordFailure());
    vi.advanceTimersByTime(60 * MINUTE);
    monitor.flush();

    expect(warn).not.toHaveBeenCalled();
  });

  it('warns once as soon as a trigger passes 1000, then sums the window up', () => {
    const warn = vi.spyOn(logApp, 'warn');
    const monitor = createTriggerVolumeMonitor();

    const failures = send(monitor, 1500);
    expect(warn).toHaveBeenCalledExactlyOnceWith(HIGH_VOLUME, { ...identity, notifications_count: 1001 });

    failures[0]();
    failures[1]();
    vi.advanceTimersByTime(60 * MINUTE);
    monitor.flush();
    monitor.flush();

    expect(warn.mock.calls.slice(1)).toEqual([[SUMMARY, { ...identity, notifications_count: 1500, failed_count: 2 }]]);
  });

  it('counts each window separately', () => {
    const warn = vi.spyOn(logApp, 'warn');
    const monitor = createTriggerVolumeMonitor();

    send(monitor, 600);
    vi.advanceTimersByTime(60 * MINUTE);
    send(monitor, 600);

    expect(warn).not.toHaveBeenCalled();
  });

  it('catches a flood spread over the hour', () => {
    const warn = vi.spyOn(logApp, 'warn');
    const monitor = createTriggerVolumeMonitor();

    for (let index = 0; index < 11; index += 1) {
      send(monitor, 100);
      vi.advanceTimersByTime(5 * MINUTE);
    }

    expect(warn).toHaveBeenCalledExactlyOnceWith(HIGH_VOLUME, { ...identity, notifications_count: 1001 });
  });
});
