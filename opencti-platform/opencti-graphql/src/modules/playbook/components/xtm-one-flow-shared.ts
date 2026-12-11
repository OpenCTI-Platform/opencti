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

import nconf from 'nconf';
import { issueXtmJwt } from '../../../domain/xtm-auth';
import { getHttpClient, getResponseError } from '../../../utils/http-client';
import { logApp, PLATFORM_VERSION } from '../../../config/conf';
import type { StixBundle } from '../../../types/stix-2-1-common';
import { addPlaybookAiAgentRunCount } from '../../../manager/telemetryManager';
import { AGENT_CALL_TIMEOUT_MS, type AgentJwtUser } from './ai-agent-shared';

/**
 * XTM One flows a playbook step runs: an XTM One flow whose entry point is a
 * "Connected platform" trigger is listed by `GET /api/v1/platform/flows` once
 * active, and runs on the bundle the step sends with
 * `POST /api/v1/platform/flows/{flow_id}/runs`. The flow receives the whole
 * bundle at once, so one call covers every entity the playbook gathered.
 */

export interface XtmOneFlow {
  id: string;
  name: string;
  description: string;
}

export interface XtmOneFlowRunResult {
  run_id: string;
  status: string;
  output: string | null;
  error: string | null;
}

// How long XTM One waits for the run before stopping it. The HTTP call
// itself gets a minute more, so XTM One answers with the stopped run
// rather than the call timing out first.
export const FLOW_RUN_TIMEOUT_SECONDS = Math.floor(AGENT_CALL_TIMEOUT_MS / 1000);
const FLOW_CALL_TIMEOUT_MS = AGENT_CALL_TIMEOUT_MS + 60 * 1000;

const xtmOneHttpClient = async (jwtUser: AgentJwtUser) => {
  const xtmOneUrl = nconf.get('xtm:xtm_one_url');
  const jwt = await issueXtmJwt(jwtUser, xtmOneUrl);
  return getHttpClient({
    baseURL: xtmOneUrl,
    responseType: 'json',
    trusted: true,
    headers: {
      Authorization: `Bearer ${jwt}`,
      'Content-Type': 'application/json',
      'X-Platform-Product': 'opencti',
      'X-Platform-Version': PLATFORM_VERSION,
    },
  });
};

/**
 * The flows ``jwtUser`` may run from a playbook. An empty list when XTM One
 * cannot be reached or predates the flow routes: the picker then stays
 * empty instead of failing the form.
 */
export const listXtmFlows = async (jwtUser: AgentJwtUser | null): Promise<XtmOneFlow[]> => {
  if (!jwtUser || !nconf.get('xtm:xtm_one_url')) {
    return [];
  }
  try {
    const httpClient = await xtmOneHttpClient(jwtUser);
    const response = await httpClient.get('/api/v1/platform/flows', { timeout: 15000 });
    return (response.data?.flows ?? []) as XtmOneFlow[];
  } catch (e: unknown) {
    const httpErr = getResponseError(e);
    logApp.warn('[PLAYBOOK XTM ONE FLOW] Failed to list the XTM One flows', {
      status: httpErr?.status,
      cause: (e as Error)?.message,
    });
    return [];
  }
};

/** The dynamic ``oneOf`` of the flow picker, sorted by name. */
export const buildFlowIdOneOf = async (jwtUser: AgentJwtUser | null): Promise<Array<{ const: string; title: string }>> => {
  const flows = await listXtmFlows(jwtUser);
  return flows
    .map((f) => ({ const: f.id, title: f.name }))
    .sort((a, b) => (a.title.toLowerCase() > b.title.toLowerCase() ? 1 : -1));
};

/**
 * Run the flow on ``bundle`` and wait for its end. Returns the run's result,
 * or null when the call could not complete (network failure, refusal);
 * errors are logged, never thrown, so the step can route the bundle to its
 * ``unmodified`` port.
 */
export const runXtmFlow = async (
  flowId: string,
  bundle: StixBundle,
  instructions: string | undefined,
  jwtUser: AgentJwtUser,
): Promise<XtmOneFlowRunResult | null> => {
  addPlaybookAiAgentRunCount();
  try {
    const httpClient = await xtmOneHttpClient(jwtUser);
    const response = await httpClient.post(
      `/api/v1/platform/flows/${encodeURIComponent(flowId)}/runs`,
      { document: bundle, instructions: instructions ?? '', wait: true, timeout_seconds: FLOW_RUN_TIMEOUT_SECONDS },
      { timeout: FLOW_CALL_TIMEOUT_MS },
    );
    return (response.data ?? null) as XtmOneFlowRunResult | null;
  } catch (e: unknown) {
    const httpErr = getResponseError(e);
    const detail = httpErr?.data?.detail ?? httpErr?.data?.message ?? (e as Error)?.message;
    logApp.error('[PLAYBOOK XTM ONE FLOW] Flow call failed', { flowId, status: httpErr?.status, detail });
    return null;
  }
};
