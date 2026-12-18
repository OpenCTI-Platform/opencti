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

import * as R from 'ramda';
import type { JSONSchemaType } from 'ajv';
import type { ExecutorParameters, PlaybookComponent } from '../playbook-types';
import type { StixBundle } from '../../../types/stix-2-1-common';
import { logApp } from '../../../config/conf';
import { isXtmOneConfigured, resolveAgentJwtUser, resolveRunAsUserId } from './ai-agent-shared';
import { buildFlowIdOneOf, startXtmFlow } from './xtm-one-flow-shared';
import { claimFlowCallbackToken, mintFlowCallbackToken, resumeFlowStep, savePendingFlowRun, XTM_ONE_FLOW_CALLBACK_PATH, XTM_ONE_FLOW_ERROR_FIELD } from './xtm-one-flow-callback';

interface XtmOneFlowConfiguration {
  flow_id: string;
  // User the flow runs as in XTM One: the cross-platform JWT carries this
  // user's email. Stored as the member-picker option.
  run_as?: { label: string; value: string };
  prompt?: string;
}

const PLAYBOOK_XTM_ONE_FLOW_COMPONENT_SCHEMA: JSONSchemaType<XtmOneFlowConfiguration> = {
  type: 'object',
  properties: {
    flow_id: {
      type: 'string',
      $ref: 'XTM One flow',
      // Populated dynamically from XTM One at schema() time.
      oneOf: [],
    },
    run_as: {
      type: 'object',
      $ref: 'Run as',
      nullable: true,
      default: null,
      oneOf: [],
    },
    prompt: {
      type: 'string',
      nullable: true,
      default: '',
      $ref: 'Instructions (optional, sent with the STIX bundle)',
      format: 'textarea',
    },
  },
  required: ['flow_id'],
};

// Continue the execution at once on `unmodified` when the run cannot start.
// With the token already sent, XTM One may have started the run after all
// (the answer was lost): claiming the token first makes its callback refused,
// so the execution never resumes twice; already claimed, the callback came
// and resumed it.
const giveUp = async (params: ExecutorParameters<XtmOneFlowConfiguration>, reason: string, tokenId?: string) => {
  if (tokenId && !(await claimFlowCallbackToken(tokenId))) {
    return;
  }
  await resumeFlowStep(
    {
      execution_id: params.executionId,
      event_id: params.eventId,
      execution_start: new Date().toISOString(),
      data_instance_id: params.dataInstanceId,
      playbook_id: params.playbookId,
      previous_step_id: params.previousPlaybookNodeId ?? params.playbookNode.id,
      step_id: params.playbookNode.id,
    },
    params.bundle,
    { ...params.bundle, [XTM_ONE_FLOW_ERROR_FIELD]: reason } as StixBundle,
  );
};

export const PLAYBOOK_XTM_ONE_FLOW_COMPONENT: PlaybookComponent<XtmOneFlowConfiguration> = {
  id: 'PLAYBOOK_XTM_ONE_FLOW_COMPONENT',
  name: 'Run XTM One flow',
  description: 'Send the whole STIX bundle to an XTM One flow and continue with the bundle it returns',
  icon: 'ai-agent',
  category: 'transform_and_enrich',
  is_entry_point: false,
  // The flow may run for hours: the step starts it and the execution
  // resumes when XTM One posts its end (xtm-one-flow-callback.ts).
  is_internal: false,
  ports: [{ id: 'out', type: 'out' }, { id: 'unmodified', type: 'out' }],
  configuration_schema: PLAYBOOK_XTM_ONE_FLOW_COMPONENT_SCHEMA,
  schema: async () => {
    // The picker lists as the seeded platform admin: a real XTM One
    // account, where the in-memory automation user has none. The step
    // checks the flow again as the identity it runs as.
    const elements = await buildFlowIdOneOf(await resolveAgentJwtUser());
    const schemaElement = { properties: { flow_id: { oneOf: elements } } };
    return R.mergeDeepRight<JSONSchemaType<XtmOneFlowConfiguration>, any>(
      PLAYBOOK_XTM_ONE_FLOW_COMPONENT_SCHEMA,
      schemaElement,
    );
  },
  notify: async (params) => {
    const { playbookNode, bundle } = params;
    const { flow_id, prompt, run_as } = playbookNode.configuration;
    if (!flow_id) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] No flow configured, returning bundle unmodified');
      await giveUp(params, 'No flow is configured.');
      return undefined;
    }
    if (!isXtmOneConfigured()) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] XTM One is not configured, returning bundle unmodified', { flowId: flow_id });
      await giveUp(params, 'XTM One is not configured.');
      return undefined;
    }
    const jwtUser = await resolveAgentJwtUser(resolveRunAsUserId(run_as));
    if (!jwtUser) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] No resolvable JWT identity for the flow call, returning bundle unmodified', { flowId: flow_id });
      await giveUp(params, 'No XTM One identity to run the flow as.');
      return undefined;
    }
    // XTM One checks that this identity may run the flow from a platform
    // (active, shared, with a platform trigger) and answers why not.
    const context = {
      execution_id: params.executionId,
      event_id: params.eventId,
      playbook_id: params.playbookId,
      step_id: playbookNode.id,
      previous_step_id: params.previousPlaybookNodeId ?? playbookNode.id,
      data_instance_id: params.dataInstanceId,
      execution_start: new Date().toISOString(),
    };
    const { token, tokenId } = await mintFlowCallbackToken(context);
    const started = await startXtmFlow(flow_id, bundle, prompt ?? undefined, { path: XTM_ONE_FLOW_CALLBACK_PATH, token }, jwtUser);
    if (started.error !== undefined) {
      await giveUp(params, started.error, tokenId);
      return undefined;
    }
    await savePendingFlowRun(tokenId, {
      context,
      run_id: started.runId,
      flow_id,
      run_as_user_id: resolveRunAsUserId(run_as),
      bundle,
      started_at: Date.now(),
    });
    return { message: `XTM One flow run ${started.runId} started, waiting for its end` };
  },
  executor: async ({ bundle }) => {
    // Runs when XTM One posted the run's end (or the run could not start):
    // the callback marked the bundle when the flow returned none.
    const reason = (bundle as unknown as Record<string, unknown>)[XTM_ONE_FLOW_ERROR_FIELD];
    if (reason !== undefined) {
      const { [XTM_ONE_FLOW_ERROR_FIELD]: _, ...given } = bundle as unknown as Record<string, unknown>;
      logApp.warn('[PLAYBOOK XTM ONE FLOW] The flow returned no bundle, returning bundle unmodified', { reason });
      return { output_port: 'unmodified', bundle: given as unknown as StixBundle, error: String(reason) };
    }
    return { output_port: 'out', bundle };
  },
};
