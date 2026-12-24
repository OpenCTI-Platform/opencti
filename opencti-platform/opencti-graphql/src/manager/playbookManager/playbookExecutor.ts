import moment from 'moment';
import * as jsonpatch from 'fast-json-patch';
import type { ComponentDefinition, PlaybookExecution, PlaybookExecutionStep } from '../../modules/playbook/playbook-types';
import type { StixBundle } from '../../types/stix-2-1-common';
import { utcDate } from '../../utils/format';
import type { ExecutionEnvelop, ExecutionEnvelopStep } from '../../types/playbookExecution';
import { redisPlaybookUpdate } from '../../database/redis';
import { logApp } from '../../config/conf';
import { UnsupportedError } from '../../config/errors';
import { PLAYBOOK_COMPONENTS } from '../../modules/playbook/playbook-components';
import type { StreamDataEvent } from '../../types/event';
import { isDebugPlaybook } from './playbookManagerUtils';
import { addPlaybookExecutionCount } from '../telemetryManager';
import { findPlaybookName } from '../../modules/playbook/playbook-step-logs';

// Only way to force the step_literal checking
// Don't try to understand, just trust
function keyStep<V>(k: `step_${string}`, v: V): { [P in `step_${string}`]: V } {
  return { [k]: v } as any; // Trust the entry checking
}

const STEP_STILL_RUNNING_WARNING_PERIOD = 5 * 60 * 1000; // 5 minutes

type ObservationFn = {
  message: string;
  status: 'success' | 'error';
  executionId: string;
  playbookId: string;
  start: string;
  end: string;
  diff: number;
  previousStepId?: string;
  stepId: string;
  previousBundle?: StixBundle | null;
  bundle?: StixBundle | null;
  error?: string;
  forceBundleTracking: boolean;
  // A waiting step: written only while the step has no record yet.
  unlessRecorded?: boolean;
};

const registerStepObservation = async (data: ObservationFn) => {
  const patch = data.previousBundle && data.bundle ? jsonpatch.compare(data.previousBundle, data.bundle) : [];
  const bundlePatch = data.previousStepId && !data.forceBundleTracking ? { patch } : { bundle: data.bundle };
  const step: ExecutionEnvelopStep = {
    message: data.message,
    status: data.status,
    previous_step_id: data.previousStepId,
    in_timestamp: data.start,
    out_timestamp: data.end,
    duration: data.diff,
    error: data.error,
    ...bundlePatch,
  };
  const envelop: ExecutionEnvelop = {
    playbook_execution_id: data.executionId,
    playbook_id: data.playbookId,
    last_execution_step: data.stepId,
    ...keyStep(`step_${data.stepId}`, step),
  };
  await redisPlaybookUpdate(envelop, data.unlessRecorded ? `step_${data.stepId}` : undefined);
};

type ExecutorFn = {
  eventId: string;
  executionId: string;
  playbookId: string;
  dataInstanceId: string;
  definition: ComponentDefinition;
  previousStep: PlaybookExecutionStep<object> | null;
  nextStep: PlaybookExecutionStep<object>;
  previousStepBundle: StixBundle | null;
  bundle: StixBundle;
  event?: StreamDataEvent;
  externalCallback?: {
    externalStartDate: Date | string;
  };
};

export const playbookExecutor = async ({
  eventId,
  executionId,
  playbookId,
  dataInstanceId,
  definition,
  previousStep,
  nextStep,
  previousStepBundle,
  bundle,
  event,
  externalCallback,
}: ExecutorFn) => {
  const currentPlaybookInDebug = isDebugPlaybook(playbookId);
  const isExternalCallback = externalCallback !== undefined;
  // Telemetry: a call with no previous step and no external callback is the
  // first step of a fresh playbook execution (every trigger path - stream,
  // cron, manual - starts this way), so count one execution here rather than
  // at each of the trigger call sites.
  if (previousStep === null && !isExternalCallback) {
    addPlaybookExecutionCount();
  }
  const start = isExternalCallback ? utcDate(externalCallback.externalStartDate) : utcDate();
  const instanceWithConfig = { ...nextStep.instance, configuration: JSON.parse(nextStep.instance.configuration ?? '{}') };
  if (nextStep.component.is_internal || isExternalCallback) {
    let execution: PlaybookExecution;
    const baseBundle = structuredClone(isExternalCallback ? previousStepBundle : bundle);
    // A step that never ends leaves no execution trace, say which one is running
    const runningSince = Date.now();
    let stepEnded = false;
    const warnStillRunning = async () => {
      const elapsed = Date.now() - runningSince;
      const playbookName = await findPlaybookName(playbookId);
      // The step may have ended during the lookup
      if (stepEnded) return;
      logApp.warn('[OPENCTI-MODULE] Playbook manager step still running', {
        manager: 'PLAYBOOK_MANAGER',
        playbookId,
        playbook_name: playbookName,
        executionId,
        eventId,
        stepId: nextStep.instance.id,
        step_name: nextStep.instance.name,
        elapsed_ms: elapsed,
      });
    };
    const stillRunningWarning = setInterval(() => void warnStillRunning(), STEP_STILL_RUNNING_WARNING_PERIOD);
    try {
      execution = await nextStep.component.executor({
        event,
        eventId,
        executionId,
        dataInstanceId,
        playbookId,
        previousPlaybookNodeId: previousStep?.instance.id,
        previousStepBundle,
        playbookNode: instanceWithConfig,
        bundle,
      }).finally(() => {
        stepEnded = true;
        clearInterval(stillRunningWarning);
      });
      // Execution was done correctly, log the step
      // For internal component, register directly the observability
      const end = utcDate();
      const durationDiff = end.diff(start);
      const duration = moment.duration(durationDiff);
      const observation: ObservationFn = {
        message: execution.error
          ? `${nextStep.instance.name.trim()} failed in ${duration.humanize()}, the playbook goes on through ${execution.output_port}`
          : `${nextStep.instance.name.trim()} successfully executed in ${duration.humanize()}`,
        status: execution.error ? 'error' : 'success',
        error: execution.error,
        executionId,
        previousStepId: previousStep?.instance?.id,
        stepId: nextStep.instance.id,
        start: start.toISOString(),
        end: end.toISOString(),
        diff: durationDiff,
        playbookId,
        previousBundle: baseBundle,
        bundle: execution.bundle,
        forceBundleTracking: execution.forceBundleTracking ?? false,
      };
      if (currentPlaybookInDebug) {
        logApp.info(`[PLAYBOOK MANAGER] Registering step observation for playbook ${playbookId}`, { observation });
      }
      await registerStepObservation(observation);
    } catch (error) {
      // Error executing the step, register
      const executionError = error as Error;
      logApp.warn('[OPENCTI-MODULE] Playbook manager executor error', { cause: error, manager: 'PLAYBOOK_MANAGER', playbookId, executionId, stepId: nextStep.instance.id });
      const end = utcDate();
      const durationDiff = end.diff(start);
      const duration = moment.duration(durationDiff);
      const logError = { message: executionError.message, stack: executionError.stack, name: executionError.name };
      const observation: ObservationFn = {
        message: `${nextStep.component.name.trim()} fail execution in ${duration.humanize()}`,
        status: 'error',
        executionId,
        previousStepId: undefined,
        stepId: nextStep.instance.id,
        start: start.toISOString(),
        end: end.toISOString(),
        diff: durationDiff,
        playbookId,
        bundle: baseBundle,
        error: JSON.stringify(logError, null, 2),
        forceBundleTracking: false,
      };
      if (currentPlaybookInDebug) {
        logApp.info(`[PLAYBOOK MANAGER] Registering step observation for playbook ${playbookId}`, { observation });
      }
      await registerStepObservation(observation);
      return;
    }
    if (currentPlaybookInDebug) {
      logApp.info(`[PLAYBOOK MANAGER] Looking for next port for playbook ${playbookId}`, { output_port: execution.output_port });
    }
    // Send the result to the next component if needed
    if (execution.output_port) {
      // Find the next op for this attachment
      const connections = definition.links.filter((c) => c.from.id === nextStep.instance.id && c.from.port === execution.output_port);
      for (let connectionIndex = 0; connectionIndex < connections.length; connectionIndex += 1) {
        const connection = connections[connectionIndex];
        const nextInstance = definition.nodes.find((c) => c.id === connection.to.id);
        const fromInstance = definition.nodes.find((c) => c.id === connection.from.id);
        if (!nextInstance || !fromInstance) {
          throw UnsupportedError('Invalid playbook, nextInstance needed');
        }
        const fromConnector = PLAYBOOK_COMPONENTS[fromInstance.component_id];
        const nextConnector = PLAYBOOK_COMPONENTS[nextInstance.component_id];
        await playbookExecutor({
          event,
          eventId,
          executionId,
          playbookId,
          dataInstanceId,
          definition,
          previousStep: { component: fromConnector, instance: fromInstance },
          nextStep: { component: nextConnector, instance: nextInstance },
          previousStepBundle,
          bundle: execution.bundle,
        });
      }
    }
  } else {
    if (!nextStep.component.notify) {
      throw UnsupportedError('Notify definition is required');
    }
    // Component must rely on an external call.
    // Execution will be continued through an external API call
    try {
      const notification = await nextStep.component.notify({
        event,
        eventId,
        executionId,
        dataInstanceId,
        playbookId,
        previousPlaybookNodeId: previousStep?.instance.id,
        playbookNode: instanceWithConfig,
        previousStepBundle,
        bundle,
      });
      if (notification) {
        // The step waits for an outside party: show it in the trace until the
        // execution resumes, which records the step again.
        const end = utcDate();
        await registerStepObservation({
          message: notification.message,
          status: 'success',
          executionId,
          previousStepId: previousStep?.instance?.id,
          stepId: nextStep.instance.id,
          start: start.toISOString(),
          end: end.toISOString(),
          diff: end.diff(start),
          playbookId,
          previousBundle: bundle,
          bundle,
          forceBundleTracking: false,
          unlessRecorded: true,
        });
      }
    } catch (error) {
      // Not recorded in the execution trace, the log is the only sign of the failure
      logApp.warn('[OPENCTI-MODULE] Playbook manager asynchronous step error', { cause: error, manager: 'PLAYBOOK_MANAGER', playbookId, executionId, stepId: nextStep.instance.id, step_name: nextStep.instance.name });
    }
  }
};
