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

import { v4 as uuidv4 } from 'uuid';
import { clearIntervalAsync, setIntervalAsync, type SetIntervalAsyncTimer } from 'set-interval-async/fixed';
import type { Moment } from 'moment/moment';
import { createStreamProcessor, fetchStreamInfo } from '../../database/stream/stream-handler';
import { type StreamProcessor } from '../../database/stream/stream-utils';
import { type PlaybookSkippedEvent, redisGetManagerEventState, redisPushPlaybookSkippedEvents, redisSetManagerEventState } from '../../database/redis';
import { lockResources } from '../../lock/master-lock';
import conf, { booleanConf, logApp } from '../../config/conf';
import { TYPE_LOCK_ERROR } from '../../config/errors';
import { AUTOMATION_MANAGER_USER, executionContext, RETENTION_MANAGER_USER, SYSTEM_USER } from '../../utils/access';
import type { SseEvent, StreamDataEvent } from '../../types/event';
import type { StixBundle, StixObject } from '../../types/stix-2-1-common';
import { streamEventId, utcDate } from '../../utils/format';
import { buildPlaybookNotRunnableError, findById, findPlaybooksForEntity } from '../../modules/playbook/playbook-domain';
import { type CronConfiguration, PLAYBOOK_INTERNAL_DATA_CRON, type StreamConfiguration } from '../../modules/playbook/playbook-components';
import { PLAYBOOK_COMPONENTS } from '../../modules/playbook/playbook-components';
import type { BasicStoreEntityPlaybook, ComponentDefinition } from '../../modules/playbook/playbook-types';
import { ENTITY_TYPE_PLAYBOOK } from '../../modules/playbook/playbook-types';
import { READ_STIX_INDICES } from '../../database/utils';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext, AuthUser } from '../../types/user';
import { type MutationPlaybookStepExecutionArgs } from '../../generated/graphql';
import { STIX_SPEC_VERSION } from '../../database/stix';
import { getEntitiesListFromCache } from '../../database/cache';
import { explainStixMatchFilterGroup } from '../../utils/filtering/filtering-stix/stix-filtering';
import { convertFiltersToQueryOptions } from '../../utils/filtering/filtering-resolution';
import { elPaginate } from '../../database/engine';
import { stixLoadByFilters, stixLoadById } from '../../database/middleware';
import { convertRelationRefsFilterKeys } from '../../utils/filtering/filtering-utils';
import { isEnterpriseEdition, isEnterpriseEditionFromSettings } from '../../enterprise-edition/ee';
import { listenPirEvents } from './listenPirEventsUtils';
import { buildPlaybookSkippedEvent, isDebugPlaybook, isFilterKeyInGroup, isValidEventType, PLAYBOOK_SKIP_SCOPE_KEYS } from './playbookManagerUtils';
import { TYPE_FILTER } from '../../utils/filtering/filtering-constants';
import { buildPlaybookEventContext } from '../../modules/playbook/playbook-utils';
import { playbookExecutor } from './playbookExecutor';
import type { BasicConnection, BasicStoreBase } from '../../types/store';
import { InterruptibleTimer } from '../interruptible-timer';
import { isModuleActivated } from '../../database/cluster-module';
import { checkPendingXtmOneFlowRuns } from '../../modules/playbook/components/xtm-one-flow-callback';

const PLAYBOOK_LIVE_KEY = conf.get('playbook_manager:lock_key');
const PLAYBOOK_CRON_KEY = conf.get('playbook_manager:lock_cron_key');
const PLAYBOOK_CRON_MAX_SIZE = conf.get('playbook_manager:cron_max_size') || 500;
const PLAYBOOK_MANAGER_NAME = 'playbook_manager';
const STREAM_SCHEDULE_TIME = 10000;
const CRON_SCHEDULE_TIME = 60000; // 1 minute

export const getManagerInfo = async () => {
  const isPlaybookManagerActivated = await isModuleActivated('PLAYBOOK_MANAGER');
  const lastProcessedEventId = await redisGetManagerEventState(PLAYBOOK_MANAGER_NAME);
  const lastManagerEventId = lastProcessedEventId ? Number(lastProcessedEventId.split('-')[0]) : 0;
  const lastProcessedEventDate = lastProcessedEventId ? utcDate(Number(lastProcessedEventId.split('-')[0])).toISOString() : null;

  const streamProcessorInfo = await fetchStreamInfo();
  const lastStreamEventId = streamProcessorInfo.lastEventId;
  const lastStreamEventDate = lastStreamEventId ? utcDate(Number(lastStreamEventId.split('-')[0])).toISOString() : null;
  const firstStreamEventId = streamProcessorInfo.firstEventId;
  const firstStreamEventDate = firstStreamEventId ? utcDate(Number(firstStreamEventId.split('-')[0])).toISOString() : null;
  const middleStreamEventId = (Number(lastStreamEventId.split('-')[0]) + Number(firstStreamEventId.split('-')[0])) / 2;
  const isManagerLate = lastManagerEventId < middleStreamEventId;
  return {
    activated: isPlaybookManagerActivated,
    lastProcessedEventId,
    lastProcessedEventDate,
    lastStreamEventId,
    lastStreamEventDate,
    firstStreamEventId,
    firstStreamEventDate,
    managerInGoodHealth: !isManagerLate,
  };
};

export const playbookStreamHandler = async (streamEvents: Array<SseEvent<StreamDataEvent>>) => {
  if (streamEvents.length === 0) {
    return;
  }
  const context = executionContext(PLAYBOOK_MANAGER_NAME);
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return;
  }
  const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(context, SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
  // Skipped events of the batch per playbook, written once per playbook at the end of the batch (bounded Redis cost)
  const skippedEventsByPlaybook = new Map<string, PlaybookSkippedEvent[]>();
  for (let index = 0; index < streamEvents.length; index += 1) {
    const streamEvent = streamEvents[index];
    const { id: eventId, data: { data, type, origin, scope } } = streamEvent;
    // For each event we need to check ifs
    for (let playbookIndex = 0; playbookIndex < playbooks.length; playbookIndex += 1) {
      try { // try catch per playbook and per event to avoid losing events if an error is thrown on a playbook event
        const playbook = playbooks[playbookIndex];
        const currentPlaybookInDebug = isDebugPlaybook(playbook.id);
        if (currentPlaybookInDebug) {
          logApp.info(`[OPENCTI-MODULE] Playbook manager processing event ${eventId} for playbook ${playbook.name} (${playbook.id})`, { event: streamEvent.data });
        }
        // Execute only of definition is available
        if (playbook.playbook_definition) {
          // Execute only if event coming from different playbook
          if (origin?.playbook_id !== playbook.internal_id) {
            const def = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
            // 01. Find the starting point of the playbook
            const instance = def.nodes.find((n) => n.id === playbook.playbook_start);
            if (instance && instance.component_id === 'PLAYBOOK_INTERNAL_DATA_STREAM') {
              if (scope === 'external') {
                const connector = PLAYBOOK_COMPONENTS[instance.component_id];
                const configuration = JSON.parse(instance.configuration ?? '{}') as StreamConfiguration;
                const {
                  filters,
                } = configuration;
                const jsonFilters = filters ? JSON.parse(filters) : null;

                const isValidEvent = isValidEventType(type, configuration);
                const eventContext = buildPlaybookEventContext(streamEvent.data);
                const explanation = await explainStixMatchFilterGroup(context, SYSTEM_USER, data, jsonFilters, eventContext, PLAYBOOK_SKIP_SCOPE_KEYS);
                const isMatch = explanation.matched;
                const entityTypeScoped = isFilterKeyInGroup(jsonFilters, TYPE_FILTER);
                const skippedEvent = buildPlaybookSkippedEvent({ eventId, eventType: type, data, isValidEvent, explanation, entityTypeScoped });
                if (skippedEvent) {
                  const playbookSkippedEvents = skippedEventsByPlaybook.get(playbook.id) ?? [];
                  playbookSkippedEvents.push(skippedEvent);
                  skippedEventsByPlaybook.set(playbook.id, playbookSkippedEvents);
                }
                if (currentPlaybookInDebug) {
                  logApp.info(`[OPENCTI-MODULE] Event match for playbook ${playbook.name} (${playbook.id})`, { isValidEvent, isMatch, skippedEvent, filters: jsonFilters });
                }
                // 02. Execute the component
                if (isValidEvent && isMatch) {
                  const nextStep = { component: connector, instance };
                  const bundle: StixBundle = {
                    id: uuidv4(),
                    spec_version: STIX_SPEC_VERSION,
                    type: 'bundle',
                    objects: [data],
                  };
                  await playbookExecutor({
                    eventId,
                    // Basic
                    executionId: uuidv4(),
                    playbookId: playbook.id,
                    dataInstanceId: data.id,
                    definition: def,
                    // Steps
                    previousStep: null,
                    nextStep,
                    // Data
                    previousStepBundle: null,
                    bundle,
                    event: streamEvent.data,
                  });
                }
              }
            }
            if (instance && instance.component_id === 'PLAYBOOK_DATA_STREAM_PIR') {
              await listenPirEvents(context, streamEvent, instance, playbook);
            }
          }
        }
      } catch (e) {
        logApp.error('[OPENCTI-MODULE] Playbook manager stream error', { cause: e, manager: 'PLAYBOOK_MANAGER' });
      }
    }
    await redisSetManagerEventState(PLAYBOOK_MANAGER_NAME, streamEvent.id);
  }
  // The skipped-events list is a diagnostic: a failed write is logged, never fails the stream
  await Promise.all(Array.from(skippedEventsByPlaybook.entries()).map(([playbookId, skippedEvents]) => {
    return redisPushPlaybookSkippedEvents(playbookId, skippedEvents).catch((e) => {
      logApp.warn('[OPENCTI-MODULE] Playbook manager could not record skipped events', { cause: e, playbookId, manager: 'PLAYBOOK_MANAGER' });
    });
  }));
};

export const executePlaybookOnEntity = async (context: AuthContext, id: string, entityId: string) => {
  // fetch playbooks allowed for this entity
  const playbooks = await findPlaybooksForEntity(context, RETENTION_MANAGER_USER, entityId);
  let playbook = null;
  // keep the playbook corresponding to the id
  const filteredPlaybooks = playbooks.filter((n) => n.id === id);
  if (filteredPlaybooks.length > 0) {
    playbook = filteredPlaybooks.at(0);
  } else {
    // Name the actual reason (unknown playbook, entry component, manual enrollment disabled, entry filter mismatch)
    throw await buildPlaybookNotRunnableError(context, RETENTION_MANAGER_USER, id, entityId);
  }
  // Execute only if definition is available
  if (playbook && playbook.playbook_definition) {
    const def = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
    const instance = def.nodes.find((n) => n.id === playbook.playbook_start);
    if (instance) {
      const connector = PLAYBOOK_COMPONENTS[instance.component_id];
      const data = await stixLoadById(context, RETENTION_MANAGER_USER, entityId) as unknown as StixObject;
      if (data) {
        try {
          const eventId = streamEventId();
          const nextStep = { component: connector, instance };
          const bundle: StixBundle = {
            id: uuidv4(),
            spec_version: STIX_SPEC_VERSION,
            type: 'bundle',
            objects: [data],
          };
          playbookExecutor({
            eventId,
            // Basic
            executionId: uuidv4(),
            playbookId: playbook.id,
            dataInstanceId: data.id,
            definition: def,
            // Steps
            previousStep: null,
            nextStep,
            // Data
            previousStepBundle: null,
            bundle,
          }).catch((err) => {
            logApp.error('[OPENCTI-MODULE] Playbook manager step executor error', { cause: err, id: entityId, manager: 'PLAYBOOK_MANAGER' });
          });
          return true;
        } catch (e) {
          logApp.warn('[OPENCTI-MODULE] Playbook manager step executor error', { cause: e, id: entityId, manager: 'PLAYBOOK_MANAGER' });
          return false;
        }
      }
    }
  }
  return false;
};

const cronTimer = new InterruptibleTimer();
const streamTimer = new InterruptibleTimer();

const checkManagerDelay = async () => {
  const { lastProcessedEventId, lastStreamEventId, firstStreamEventId, managerInGoodHealth } = await getManagerInfo();
  if (!managerInGoodHealth) {
    logApp.warn('[OPENCTI-MODULE] Playbook manager is late to process events', { lastProcessedEventId, firstStreamEventId, lastStreamEventId });
  }
};

const shouldTriggerNow = (cronConfiguration: CronConfiguration, baseDate: Moment): boolean => {
  const now = baseDate.clone().startOf('minutes'); // 2022-11-25T19:11:00.000Z
  const { triggerTime } = cronConfiguration;
  switch (cronConfiguration.period) {
    case 'minute': {
      // Need to check if time is aligned on the perfect hour
      const nowMinuteAlign = now.clone().startOf('minutes');
      return now.isSame(nowMinuteAlign);
    }
    case 'hour': {
      // Need to check if time is aligned on the perfect hour
      const nowHourAlign = now.clone().startOf('hours');
      return now.isSame(nowHourAlign);
    }
    case 'day': {
      // Need to check if time is aligned on the day hour (like 19:11:00.000Z)
      const dayTime = `${now.clone().format('HH:mm:ss.SSS')}Z`;
      return triggerTime === dayTime;
    }
    case 'week': {
      // Need to check if time is aligned on the week hour (like 1-19:11:00.000Z)
      // 1 being Monday and 7 being Sunday.
      const weekTime = `${now.clone().isoWeekday()}-${now.clone().format('HH:mm:ss.SSS')}Z`;
      return triggerTime === weekTime;
    }
    case 'month': {
      // Need to check if time is aligned on the month hour (like 22-19:11:00.000Z)
      const monthTime = `${now.clone().date()}-${now.clone().format('HH:mm:ss.SSS')}Z`;
      return triggerTime === monthTime;
    }
    default:
      return false;
  }
};
export const handlePlaybookCrons = async (context: AuthContext) => {
  const baseDate = utcDate().startOf('minutes');
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    return;
  }
  // Get playbook crons that need to be executed
  const playbooks = await getEntitiesListFromCache<BasicStoreEntityPlaybook>(context, SYSTEM_USER, ENTITY_TYPE_PLAYBOOK);
  for (let playbookIndex = 0; playbookIndex < playbooks.length; playbookIndex += 1) {
    const playbook = playbooks[playbookIndex];
    try { // try catch per playbook to avoid stopping the cron loop if an error is thrown on a playbook
      // Execute only of definition is available
      if (playbook.playbook_definition) {
        // Execute only if event coming from different playbook
        const def = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
        // 01. Find the starting point of the playbook
        const instance = def.nodes.find((n) => n.id === playbook.playbook_start);
        if (instance && instance.component_id === PLAYBOOK_INTERNAL_DATA_CRON.id) {
          const connector = PLAYBOOK_COMPONENTS[instance.component_id];
          const cronConfiguration = JSON.parse(instance.configuration ?? '{}') as CronConfiguration;
          if (shouldTriggerNow(cronConfiguration, baseDate) && cronConfiguration.filters) {
            logApp.info(`[OPENCTI-MODULE] Running playbook ${instance.name} for cron ${cronConfiguration.period} (${cronConfiguration.triggerTime})`);
            const jsonFilters = JSON.parse(cronConfiguration.filters);
            const convertedFilters = convertRelationRefsFilterKeys(jsonFilters);
            let conversionOpts = {};
            if (cronConfiguration.onlyLast) {
              const fromDate = baseDate.clone().subtract(1, cronConfiguration.period).toDate();
              conversionOpts = { ...conversionOpts, after: fromDate };
            }
            const queryOptions = await convertFiltersToQueryOptions(convertedFilters, conversionOpts);
            if (cronConfiguration.includeAll) {
              const opts = { ...queryOptions };
              const results = await stixLoadByFilters(context, AUTOMATION_MANAGER_USER, null, opts);
              if (results && results.length > 0) {
                try {
                  const eventId = streamEventId(null);
                  const nextStep = { component: connector, instance };
                  const bundle: StixBundle = {
                    id: uuidv4(),
                    spec_version: STIX_SPEC_VERSION,
                    type: 'bundle',
                    objects: results,
                  };
                  await playbookExecutor({
                    eventId,
                    // Basic
                    executionId: uuidv4(),
                    playbookId: playbook.id,
                    dataInstanceId: results[0].id,
                    definition: def,
                    // Steps
                    previousStep: null,
                    nextStep,
                    // Data
                    previousStepBundle: null,
                    bundle,
                  });
                } catch (e) {
                  logApp.warn('[OPENCTI-MODULE] Playbook manager cron error', { cause: e, id: results[0].id, manager: 'PLAYBOOK_MANAGER' });
                }
              }
            } else {
              const opts = { ...queryOptions, first: PLAYBOOK_CRON_MAX_SIZE };
              const result = await elPaginate(context, RETENTION_MANAGER_USER, READ_STIX_INDICES, opts) as BasicConnection<BasicStoreBase>;
              const elements = result.edges;
              logApp.info(`[OPENCTI-MODULE] Running playbook ${instance.name} on ${elements.length} elements`);
              for (let index = 0; index < elements.length; index += 1) {
                const { node } = elements[index];
                const data = await stixLoadById(context, RETENTION_MANAGER_USER, node.internal_id) as unknown as StixObject;
                if (data) {
                  try {
                    const eventId = streamEventId(null, index);
                    const nextStep = { component: connector, instance };
                    const bundle: StixBundle = {
                      id: uuidv4(),
                      spec_version: STIX_SPEC_VERSION,
                      type: 'bundle',
                      objects: [data],
                    };
                    await playbookExecutor({
                      eventId,
                      // Basic
                      executionId: uuidv4(),
                      playbookId: playbook.id,
                      dataInstanceId: data.id,
                      definition: def,
                      // Steps
                      previousStep: null,
                      nextStep,
                      // Data
                      previousStepBundle: null,
                      bundle,
                    });
                  } catch (e) {
                    logApp.warn('[OPENCTI-MODULE] Playbook manager cron error', { cause: e, id: node.id, manager: 'PLAYBOOK_MANAGER' });
                  }
                }
              }
            }
          }
        }
      }
    } catch (e) {
      logApp.error('[OPENCTI-MODULE] Playbook manager cron playbook error', { cause: e, id: playbook.id, manager: 'PLAYBOOK_MANAGER' });
    }
  }
};

const initPlaybookManager = () => {
  const WAIT_TIME_ACTION = 2000;
  let streamScheduler: SetIntervalAsyncTimer<[]>;
  let cronScheduler: SetIntervalAsyncTimer<[]>;
  let streamProcessor: StreamProcessor;
  let running = false;
  let shutdown = false;

  const playbookHandler = async () => {
    let lock;
    try {
      // Lock the manager
      lock = await lockResources([PLAYBOOK_LIVE_KEY], { retryCount: 0 });
      running = true;
      logApp.info('[OPENCTI-MODULE] Running playbook manager');
      streamProcessor = createStreamProcessor('Playbook manager', playbookStreamHandler, { withInternal: true });
      const lastEventState = await redisGetManagerEventState(PLAYBOOK_MANAGER_NAME);
      await streamProcessor.start(lastEventState ?? 'live');
      let delayCheckerCounter = 0;
      while (!shutdown && streamProcessor.running()) {
        lock.signal.throwIfAborted();
        await streamTimer.start(WAIT_TIME_ACTION);
        if (++delayCheckerCounter >= 10) {
          await checkManagerDelay();
          delayCheckerCounter = 0;
        }
      }
      logApp.info('[OPENCTI-MODULE] End of playbook manager processing (live)');
    } catch (e: any) {
      if (e.name === TYPE_LOCK_ERROR) {
        logApp.debug('[OPENCTI-MODULE] Playbook manager already started by another API');
      } else {
        logApp.error('[OPENCTI-MODULE] Playbook manager error', { cause: e, manager: 'PLAYBOOK_MANAGER' });
      }
    } finally {
      if (streamProcessor) await streamProcessor.shutdown();
      if (lock) await lock.unlock();
    }
  };
  const PlaybookCronHandler = async () => {
    const context = executionContext(PLAYBOOK_MANAGER_NAME);
    let lock;
    try {
      // Lock the manager
      lock = await lockResources([PLAYBOOK_CRON_KEY], { retryCount: 0 });
      logApp.info('[OPENCTI-MODULE] Running playbook manager (cron)');
      while (!shutdown) {
        lock.signal.throwIfAborted();
        await handlePlaybookCrons(context);
        await checkPendingXtmOneFlowRuns().catch((e) => {
          logApp.error('[OPENCTI-MODULE] Playbook manager XTM One flow runs check error', { cause: e, manager: 'PLAYBOOK_MANAGER' });
        });
        await cronTimer.start(CRON_SCHEDULE_TIME);
      }
      logApp.info('[OPENCTI-MODULE] End of playbook manager processing (cron)');
    } catch (e: any) {
      if (e.name === TYPE_LOCK_ERROR) {
        logApp.debug('[OPENCTI-MODULE] Playbook manager (cron) already started by another API');
      } else {
        logApp.error('[OPENCTI-MODULE] Playbook manager cron handler error', { cause: e, manager: 'PLAYBOOK_MANAGER' });
      }
    } finally {
      if (lock) await lock.unlock();
    }
  };
  return {
    start: async () => {
      streamScheduler = setIntervalAsync(async () => {
        await playbookHandler();
      }, STREAM_SCHEDULE_TIME);
      cronScheduler = setIntervalAsync(async () => {
        await PlaybookCronHandler();
      }, CRON_SCHEDULE_TIME);
    },
    status: (settings?: BasicStoreSettings) => {
      return {
        id: 'PLAYBOOK_MANAGER',
        enable: isEnterpriseEditionFromSettings(settings) && booleanConf('playbook_manager:enabled', false),
        running,
      };
    },
    shutdown: async () => {
      const startTime = Date.now();
      logApp.info('[OPENCTI-MODULE] Stopping playbook manager');
      shutdown = true;
      streamTimer.interrupt();
      cronTimer.interrupt();
      if (streamScheduler) await clearIntervalAsync(streamScheduler);
      if (cronScheduler) await clearIntervalAsync(cronScheduler);
      logApp.info(`[OPENCTI-MODULE] Playbook manager stopped in ${new Date().getTime() - startTime} ms`);
      return true;
    },
  };
};

export interface PlaybookStepResume {
  execution_id: string;
  event_id: string;
  execution_start: Date | string;
  data_instance_id: string;
  playbook_id: string;
  previous_step_id: string;
  step_id: string;
  previousBundle: StixBundle | null;
  bundle: StixBundle;
  // Resume only while the playbook runs: for a step that waits long enough for
  // the playbook to be stopped meanwhile.
  onlyIfRunning?: boolean;
}

// Continue an execution at the asynchronous step `step_id`: its component's
// executor runs on what the outside party sent back, then the playbook goes on
// from the port it picks. False when the playbook or the step no longer exists,
// or with `onlyIfRunning`, when the playbook is stopped.
export const resumePlaybookStep = async (context: AuthContext, user: AuthUser, args: PlaybookStepResume) => {
  const playbook = await findById(context, user, args.playbook_id);
  if (!playbook || (args.onlyIfRunning && !playbook.playbook_running)) {
    return false;
  }
  const def = JSON.parse(playbook.playbook_definition) as ComponentDefinition;
  const nextInstance = def.nodes.find((n) => n.id === args.step_id);
  const previousInstance = def.nodes.find((n) => n.id === args.previous_step_id);
  if (!nextInstance || !previousInstance) {
    return false;
  }
  const connector = PLAYBOOK_COMPONENTS[nextInstance.component_id];
  // 02. Execute the component
  const nextStep = { component: connector, instance: nextInstance };
  const previousStep = { component: connector, instance: previousInstance };
  return playbookExecutor({
    eventId: args.event_id,
    executionId: args.execution_id,
    playbookId: args.playbook_id,
    dataInstanceId: args.data_instance_id,
    definition: def,
    previousStep,
    nextStep,
    previousStepBundle: args.previousBundle,
    bundle: args.bundle,
    externalCallback: {
      externalStartDate: args.execution_start,
    },
  }).then(() => true);
};

export const playbookStepExecution = async (context: AuthContext, user: AuthUser, args: MutationPlaybookStepExecutionArgs) => {
  return resumePlaybookStep(context, user, {
    ...args,
    previousBundle: JSON.parse(args.previous_bundle),
    bundle: JSON.parse(args.bundle) as StixBundle,
  });
};

const playbookManager = initPlaybookManager();

export default playbookManager;
