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

import conf, { logApp } from '../../config/conf';

/**
 * Dispatcher of the playbook executions triggered by the stream.
 *
 * The playbook manager reads the stream with a single consumer. Running every
 * execution inline in that consumer lets one slow step (an AI agent call that
 * takes minutes, an external notification) block every other playbook and every
 * later event. The consumer now only matches and hands the execution to this
 * dispatcher, which:
 * - runs executions concurrently, with a global bound and a bound per playbook,
 *   so one playbook can never take every slot;
 * - runs at most one execution at a time per (playbook, entity), and coalesces
 *   the events that arrive meanwhile: only the latest one is kept, so a burst of
 *   updates on one entity gives one execution on its latest state;
 * - caps the executions per (playbook, entity) in a time window (loop guard): past
 *   the cap a warning is logged and the latest event is deferred to the end of
 *   the window, never dropped;
 * - applies backpressure on the consumer when too many executions are waiting,
 *   so memory stays bounded and the lag shows in the manager health.
 */

export interface PlaybookStreamTask {
  playbookId: string;
  entityId: string;
  eventId: string;
  run: () => Promise<unknown>;
}

export interface PlaybookStreamDispatcherOptions {
  maxConcurrency: number;
  maxConcurrencyPerPlaybook: number;
  maxPending: number;
  maxExecutionsPerEntity: number;
  executionWindowMs: number;
  now?: () => number;
}

export interface PlaybookStreamDispatcherStats {
  running: number;
  pending: number;
  deferred: number;
  executed: number;
  coalesced: number;
  limited: number;
}

interface KeyState {
  playbookId: string;
  running: boolean;
  pending: PlaybookStreamTask | null;
  starts: number[]; // start times of the executions inside the window
  deferredTimer: ReturnType<typeof setTimeout> | null;
  limitWarned: boolean;
}

const keyOf = (playbookId: string, entityId: string) => `${playbookId}|${entityId}`;

const SWEEP_EVERY_DISPATCHES = 1000;

export class PlaybookStreamDispatcher {
  private readonly options: Required<PlaybookStreamDispatcherOptions>;

  private readonly states = new Map<string, KeyState>();

  private readonly ready: string[] = []; // keys with a pending task, not running, not deferred, in arrival order

  private readonly runningByPlaybook = new Map<string, number>();

  private running = 0;

  private pending = 0;

  private executed = 0;

  private coalesced = 0;

  private limited = 0;

  private dispatches = 0;

  private roomWaiters: Array<() => void> = [];

  private idleWaiters: Array<() => void> = [];

  constructor(options: PlaybookStreamDispatcherOptions) {
    this.options = {
      now: () => Date.now(),
      ...options,
      maxConcurrency: Math.max(1, options.maxConcurrency),
      maxConcurrencyPerPlaybook: Math.max(1, Math.min(options.maxConcurrencyPerPlaybook, options.maxConcurrency)),
      maxPending: Math.max(1, options.maxPending),
      maxExecutionsPerEntity: Math.max(1, options.maxExecutionsPerEntity),
      executionWindowMs: Math.max(1, options.executionWindowMs),
    };
  }

  /**
   * Hand an execution to the dispatcher. Resolves once the task is accepted
   * (started, queued or coalesced), not when it finishes. Waits only when the
   * number of waiting executions reached maxPending (backpressure).
   */
  async dispatch(task: PlaybookStreamTask): Promise<void> {
    const key = keyOf(task.playbookId, task.entityId);
    while (this.pending >= this.options.maxPending && !this.states.get(key)?.pending) {
      await new Promise<void>((resolve) => {
        this.roomWaiters.push(resolve);
      });
    }
    this.dispatches += 1;
    if (this.dispatches % SWEEP_EVERY_DISPATCHES === 0) {
      this.sweep();
    }
    let state = this.states.get(key);
    if (!state) {
      state = { playbookId: task.playbookId, running: false, pending: null, starts: [], deferredTimer: null, limitWarned: false };
      this.states.set(key, state);
    }
    if (state.pending) {
      // An execution of this playbook on this entity is already waiting: keep only the latest event
      state.pending = task;
      this.coalesced += 1;
      return;
    }
    state.pending = task;
    this.pending += 1;
    if (!state.running && !state.deferredTimer) {
      this.ready.push(key);
    }
    this.pump();
  }

  /** Resolves when nothing runs and nothing waits (deferred executions included). */
  async idle(): Promise<void> {
    if (this.isIdle()) {
      return;
    }
    await new Promise<void>((resolve) => {
      this.idleWaiters.push(resolve);
    });
  }

  stats(): PlaybookStreamDispatcherStats {
    let deferred = 0;
    this.states.forEach((state) => {
      if (state.deferredTimer) deferred += 1;
    });
    return {
      running: this.running,
      pending: this.pending,
      deferred,
      executed: this.executed,
      coalesced: this.coalesced,
      limited: this.limited,
    };
  }

  private isIdle() {
    return this.running === 0 && this.pending === 0;
  }

  private pruneStarts(state: KeyState) {
    const windowStart = this.options.now() - this.options.executionWindowMs;
    while (state.starts.length > 0 && state.starts[0] <= windowStart) {
      state.starts.shift();
    }
    if (state.starts.length < this.options.maxExecutionsPerEntity) {
      state.limitWarned = false;
    }
  }

  private defer(key: string, state: KeyState) {
    const releaseIn = Math.max(0, state.starts[0] + this.options.executionWindowMs - this.options.now());
    this.limited += 1;
    if (!state.limitWarned) {
      state.limitWarned = true;
      const [playbookId, entityId] = key.split('|');
      logApp.warn('[OPENCTI-MODULE] Playbook manager loop guard: too many executions of one playbook on one entity, the latest event is deferred', {
        manager: 'PLAYBOOK_MANAGER',
        playbookId,
        entityId,
        executions: state.starts.length,
        windowMs: this.options.executionWindowMs,
        deferredMs: releaseIn,
      });
    }
    const timer = setTimeout(() => {
      state.deferredTimer = null;
      if (state.pending && !state.running) {
        this.ready.push(key);
      }
      this.pump();
    }, releaseIn);
    if (typeof timer === 'object' && typeof timer.unref === 'function') {
      timer.unref();
    }
    state.deferredTimer = timer;
  }

  private pump() {
    let index = 0;
    while (this.running < this.options.maxConcurrency && index < this.ready.length) {
      const key = this.ready[index];
      const state = this.states.get(key);
      if (!state || !state.pending || state.running || state.deferredTimer) {
        this.ready.splice(index, 1);
        continue;
      }
      const playbookRunning = this.runningByPlaybook.get(state.playbookId) ?? 0;
      if (playbookRunning >= this.options.maxConcurrencyPerPlaybook) {
        // This playbook already uses its share: let the next playbooks go first, keep the key in place
        index += 1;
        continue;
      }
      this.ready.splice(index, 1);
      this.pruneStarts(state);
      if (state.starts.length >= this.options.maxExecutionsPerEntity) {
        this.defer(key, state);
        continue;
      }
      this.start(key, state);
    }
    this.notify();
  }

  private start(key: string, state: KeyState) {
    const task = state.pending as PlaybookStreamTask;
    state.pending = null;
    state.running = true;
    state.starts.push(this.options.now());
    this.pending -= 1;
    this.running += 1;
    this.runningByPlaybook.set(state.playbookId, (this.runningByPlaybook.get(state.playbookId) ?? 0) + 1);
    const finish = () => {
      state.running = false;
      this.running -= 1;
      this.executed += 1;
      const playbookRunning = (this.runningByPlaybook.get(state.playbookId) ?? 1) - 1;
      if (playbookRunning > 0) {
        this.runningByPlaybook.set(state.playbookId, playbookRunning);
      } else {
        this.runningByPlaybook.delete(state.playbookId);
      }
      if (state.pending && !state.deferredTimer) {
        this.ready.push(key);
      }
      this.pump();
    };
    let execution: Promise<unknown>;
    try {
      execution = Promise.resolve(task.run());
    } catch (e) {
      execution = Promise.reject(e);
    }
    execution
      .catch((e) => {
        logApp.error('[OPENCTI-MODULE] Playbook manager stream execution error', {
          cause: e,
          manager: 'PLAYBOOK_MANAGER',
          playbookId: task.playbookId,
          entityId: task.entityId,
          eventId: task.eventId,
        });
      })
      .finally(finish);
  }

  private notify() {
    if (this.pending < this.options.maxPending && this.roomWaiters.length > 0) {
      const waiters = this.roomWaiters;
      this.roomWaiters = [];
      waiters.forEach((resolve) => resolve());
    }
    if (this.isIdle() && this.idleWaiters.length > 0) {
      const waiters = this.idleWaiters;
      this.idleWaiters = [];
      waiters.forEach((resolve) => resolve());
    }
  }

  // Forget the keys with nothing running, nothing waiting and no execution left in the window
  private sweep() {
    this.states.forEach((state, key) => {
      if (state.running || state.pending || state.deferredTimer) {
        return;
      }
      this.pruneStarts(state);
      if (state.starts.length === 0) {
        this.states.delete(key);
      }
    });
  }
}

const positiveConf = (key: string, defaultValue: number) => {
  const value = Number(conf.get(key));
  return Number.isFinite(value) && value > 0 ? value : defaultValue;
};

export const PLAYBOOK_STREAM_MAX_CONCURRENCY = positiveConf('playbook_manager:stream_max_concurrency', 8);

const playbookStreamDispatcher = new PlaybookStreamDispatcher({
  maxConcurrency: PLAYBOOK_STREAM_MAX_CONCURRENCY,
  maxConcurrencyPerPlaybook: positiveConf('playbook_manager:stream_max_concurrency_per_playbook', Math.max(1, Math.floor(PLAYBOOK_STREAM_MAX_CONCURRENCY / 2))),
  maxPending: positiveConf('playbook_manager:stream_max_pending', 1000),
  maxExecutionsPerEntity: positiveConf('playbook_manager:stream_max_executions_per_entity', 20),
  executionWindowMs: positiveConf('playbook_manager:stream_execution_window', 900000),
});

/** Hand a stream-triggered playbook execution to the shared dispatcher (see PlaybookStreamDispatcher). */
export const dispatchPlaybookStreamExecution = (task: PlaybookStreamTask) => playbookStreamDispatcher.dispatch(task);

export const getPlaybookStreamDispatcherStats = () => playbookStreamDispatcher.stats();
