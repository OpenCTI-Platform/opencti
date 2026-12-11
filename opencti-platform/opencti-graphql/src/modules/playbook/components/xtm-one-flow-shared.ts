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
import type { AgentJwtUser } from './ai-agent-shared';

/**
 * XTM One flows a playbook step runs: an XTM One flow whose entry point is a
 * "Connected platform" trigger is listed by `GET /api/v1/platform/flows` once
 * active, and runs on the bundle the step sends with
 * `POST /api/v1/platform/flows/{flow_id}/runs`. The flow receives the whole
 * bundle at once, so one call covers every entity the playbook gathered, and
 * its end comes back on a callback (`xtm-one-flow-callback.ts`).
 */

export interface XtmOneFlow {
  id: string;
  name: string;
  description: string;
}

export interface XtmOneFlowCallback {
  // A path on this platform, which XTM One joins to the URL it has this platform registered at.
  path: string;
  token: string;
}

// Starting a run answers at once; the bundle may still be large to send.
const FLOW_START_TIMEOUT_MS = 2 * 60 * 1000;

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
 * Start the flow on ``bundle`` without waiting: XTM One posts the run's end to
 * ``callback``. Returns the run id, or null when the run could not start
 * (network failure, refusal); errors are logged, never thrown.
 */
export const startXtmFlow = async (
  flowId: string,
  bundle: StixBundle,
  instructions: string | undefined,
  callback: XtmOneFlowCallback,
  jwtUser: AgentJwtUser,
): Promise<string | null> => {
  addPlaybookAiAgentRunCount();
  try {
    const httpClient = await xtmOneHttpClient(jwtUser);
    const response = await httpClient.post(
      `/api/v1/platform/flows/${encodeURIComponent(flowId)}/runs`,
      { document: bundle, instructions: instructions ?? '', wait: false, callback },
      { timeout: FLOW_START_TIMEOUT_MS },
    );
    return (response.data?.run_id as string | undefined) ?? null;
  } catch (e: unknown) {
    const httpErr = getResponseError(e);
    const detail = httpErr?.data?.detail ?? httpErr?.data?.message ?? (e as Error)?.message;
    logApp.error('[PLAYBOOK XTM ONE FLOW] Flow call failed', { flowId, status: httpErr?.status, detail });
    return null;
  }
};
