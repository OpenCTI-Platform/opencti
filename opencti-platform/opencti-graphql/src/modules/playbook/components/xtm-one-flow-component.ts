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
import type { PlaybookComponent } from '../playbook-types';
import type { StixBundle, StixObject } from '../../../types/stix-2-1-common';
import { logApp } from '../../../config/conf';
import { isXtmOneConfigured, resolveAgentJwtUser, resolveRunAsUserId } from './ai-agent-shared';
import { parseStixBundle } from './ai-agent-component';
import { buildFlowIdOneOf, listXtmFlows, runXtmFlow } from './xtm-one-flow-shared';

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

export const PLAYBOOK_XTM_ONE_FLOW_COMPONENT: PlaybookComponent<XtmOneFlowConfiguration> = {
  id: 'PLAYBOOK_XTM_ONE_FLOW_COMPONENT',
  name: 'Run XTM One flow',
  description: 'Send the whole STIX bundle to an XTM One flow and continue with the bundle it returns',
  icon: 'ai-agent',
  category: 'transform_and_enrich',
  is_entry_point: false,
  is_internal: true,
  ports: [{ id: 'out', type: 'out' }, { id: 'unmodified', type: 'out' }],
  configuration_schema: PLAYBOOK_XTM_ONE_FLOW_COMPONENT_SCHEMA,
  schema: async () => {
    // The picker lists as the seeded platform admin: a real XTM One
    // account, where the in-memory automation user has none. The executor
    // checks the flow again as the identity the step runs as.
    const elements = await buildFlowIdOneOf(await resolveAgentJwtUser());
    const schemaElement = { properties: { flow_id: { oneOf: elements } } };
    return R.mergeDeepRight<JSONSchemaType<XtmOneFlowConfiguration>, any>(
      PLAYBOOK_XTM_ONE_FLOW_COMPONENT_SCHEMA,
      schemaElement,
    );
  },
  executor: async ({ playbookNode, bundle }) => {
    const { flow_id, prompt, run_as } = playbookNode.configuration;
    if (!flow_id) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] No flow configured, returning bundle unmodified');
      return { output_port: 'unmodified', bundle };
    }
    if (!isXtmOneConfigured()) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] XTM One is not configured, returning bundle unmodified', { flowId: flow_id });
      return { output_port: 'unmodified', bundle };
    }
    const jwtUser = await resolveAgentJwtUser(resolveRunAsUserId(run_as));
    if (!jwtUser) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] No resolvable JWT identity for the flow call, returning bundle unmodified', { flowId: flow_id });
      return { output_port: 'unmodified', bundle };
    }
    // Defense in depth: the configured flow must still be one this
    // identity may run from a platform. AJV `oneOf` only covers saves made
    // through the schema resolver, and a flow can be deactivated, unshared
    // or lose its platform trigger after the playbook was saved.
    const flows = await listXtmFlows(jwtUser);
    if (!flows.some((f) => f.id === flow_id)) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] Configured flow is not callable by the run-as identity, returning bundle unmodified', { flowId: flow_id });
      return { output_port: 'unmodified', bundle };
    }
    const result = await runXtmFlow(flow_id, bundle, prompt ?? undefined, jwtUser);
    if (!result || result.status !== 'completed' || !result.output) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] Flow run did not complete with an output, returning bundle unmodified', {
        flowId: flow_id,
        runId: result?.run_id,
        status: result?.status,
        error: result?.error,
      });
      return { output_port: 'unmodified', bundle };
    }
    const returned = parseStixBundle(result.output);
    if (!returned) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] Could not parse the flow output as a STIX bundle', {
        flowId: flow_id,
        runId: result.run_id,
        outputPreview: result.output.slice(0, 200),
      });
      return { output_port: 'unmodified', bundle };
    }
    // Keep the original envelope (id / spec_version) so downstream nodes
    // that key off them stay stable; the flow decides the objects.
    const nextBundle: StixBundle = { ...bundle, objects: (returned.objects ?? []) as StixObject[] };
    return { output_port: 'out', bundle: nextBundle };
  },
};
