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
import { jwtVerify, SignJWT } from 'jose';
import { logApp } from '../../../config/conf';
import { getPlatformCrypto } from '../../../utils/platformCrypto';
import { memoize } from '../../../utils/memoize';
import { redisClaimXtmOneFlowCallback } from '../../../database/redis';
import { executionContext, SYSTEM_USER } from '../../../utils/access';
import type { StixBundle } from '../../../types/stix-2-1-common';
import { parseStixBundle } from './ai-agent-component';

/**
 * The way back of the "Run XTM One flow" step. The step does not wait for the
 * flow: it starts the run with a callback (a path on this platform and a token
 * minted for this one step of this one execution) and the execution stops
 * there. When the run ends, XTM One posts its result with the token to
 * `XTM_ONE_FLOW_CALLBACK_PATH`; the token says where the execution resumes,
 * and the step's executor continues it on the `out` port with the bundle the
 * flow returned, or on `unmodified` with the bundle it had.
 *
 * The token is signed with a key derived for this use only, so no other
 * token of the platform is accepted here and this one is accepted nowhere
 * else, and it is used once (Redis).
 */

export const XTM_ONE_FLOW_CALLBACK_PATH = '/playbook/xtm-one-flow/callback';
// Set on the bundle handed to the executor when the flow returned no bundle:
// the executor strips it and continues on `unmodified`.
export const XTM_ONE_FLOW_ERROR_FIELD = 'x_opencti_xtm_one_flow_error';
// A flow run may sleep and wait for days; past this the step is given up.
export const XTM_ONE_FLOW_CALLBACK_TTL_SECONDS = 7 * 24 * 3600;

const TOKEN_ISSUER = 'opencti-playbook';
const TOKEN_AUDIENCE = 'xtm-one-flow-callback';

export interface FlowCallbackContext {
  execution_id: string;
  event_id: string;
  playbook_id: string;
  step_id: string;
  previous_step_id: string;
  data_instance_id: string;
  execution_start: string;
}

export interface FlowCallbackBody {
  token?: unknown;
  run_id?: unknown;
  status?: unknown;
  output?: unknown;
  error?: unknown;
  document?: unknown;
}

const getCallbackSecret = memoize(async () => {
  const factory = await getPlatformCrypto();
  return Buffer.from(await factory.deriveSecret(['playbook', 'xtm-one-flow-callback'], 1), 'base64');
});

export const mintFlowCallbackToken = async (context: FlowCallbackContext): Promise<string> => {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ ctx: context })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(TOKEN_ISSUER)
    .setAudience(TOKEN_AUDIENCE)
    .setIssuedAt(now)
    .setExpirationTime(now + XTM_ONE_FLOW_CALLBACK_TTL_SECONDS)
    .setJti(uuidv4())
    .sign(await getCallbackSecret());
};

/**
 * The execution a token resumes, once: null when the token is not one this
 * platform minted, has expired or was already used.
 */
export const consumeFlowCallbackToken = async (token: unknown): Promise<FlowCallbackContext | null> => {
  if (typeof token !== 'string' || token.length === 0) {
    return null;
  }
  let payload;
  try {
    ({ payload } = await jwtVerify(token, await getCallbackSecret(), {
      algorithms: ['HS256'],
      issuer: TOKEN_ISSUER,
      audience: TOKEN_AUDIENCE,
    }));
  } catch {
    return null;
  }
  const context = payload.ctx as FlowCallbackContext | undefined;
  if (!payload.jti || !payload.exp || !context?.execution_id || !context.playbook_id || !context.step_id) {
    return null;
  }
  const claimed = await redisClaimXtmOneFlowCallback(payload.jti, payload.exp - Math.floor(Date.now() / 1000));
  return claimed ? context : null;
};

const isStixBundle = (value: unknown): value is StixBundle => {
  return typeof value === 'object' && value !== null && (value as StixBundle).type === 'bundle'
    && Array.isArray((value as StixBundle).objects);
};

/**
 * What the step continues with. XTM One sends back the bundle the step gave
 * (`document`): the bundle the flow returned keeps its envelope (id,
 * spec_version) and takes the flow's objects; a run that returned none
 * continues with the bundle as given, marked with why.
 */
export const flowCallbackBundles = (body: FlowCallbackBody): { bundle: StixBundle; previousBundle: StixBundle | null } => {
  const given: StixBundle | null = isStixBundle(body.document) ? body.document : null;
  if (body.status === 'completed' && typeof body.output === 'string') {
    const returned = parseStixBundle(body.output);
    if (returned) {
      return { bundle: given ? { ...given, objects: returned.objects ?? [] } : returned, previousBundle: given };
    }
  }
  const error = typeof body.error === 'string' && body.error ? body.error : undefined;
  const reason = error ?? (body.status === 'completed'
    ? 'The flow output is not a STIX bundle.'
    : `The flow run ended ${String(body.status ?? 'without a result')}.`);
  const base = given ?? ({ type: 'bundle', id: `bundle--${uuidv4()}`, objects: [] } as unknown as StixBundle);
  return { bundle: { ...base, [XTM_ONE_FLOW_ERROR_FIELD]: reason } as StixBundle, previousBundle: given };
};

/**
 * Handle XTM One's call. Answers the HTTP status: 202 once the execution is
 * resumed in the background, 401 for a token that is not valid (any more),
 * 400 for a body that is not one.
 */
export const handleFlowCallback = async (body: FlowCallbackBody | undefined): Promise<number> => {
  if (!body || typeof body !== 'object') {
    return 400;
  }
  const context = await consumeFlowCallbackToken(body.token);
  if (!context) {
    return 401;
  }
  const { bundle, previousBundle } = flowCallbackBundles(body);
  // Imported here: the playbook manager imports every component.
  const { resumePlaybookStep } = await import('../../../manager/playbookManager/playbookManager');
  resumePlaybookStep(executionContext('playbook_xtm_one_flow_callback'), SYSTEM_USER, {
    ...context,
    previousBundle,
    bundle,
  }).then((resumed) => {
    if (!resumed) {
      logApp.warn('[PLAYBOOK XTM ONE FLOW] The playbook or its step is gone, the flow result is dropped', {
        playbookId: context.playbook_id,
        stepId: context.step_id,
        runId: body.run_id,
      });
    }
  }).catch((e) => {
    logApp.error('[PLAYBOOK XTM ONE FLOW] Could not resume the playbook after the flow run', {
      cause: e,
      playbookId: context.playbook_id,
      runId: body.run_id,
    });
  });
  return 202;
};

export const postXtmOneFlowCallback = async (req: { body?: FlowCallbackBody }, res: { status: (code: number) => { end: () => void } }) => {
  try {
    res.status(await handleFlowCallback(req.body)).end();
  } catch (e) {
    logApp.error('[PLAYBOOK XTM ONE FLOW] Flow callback failed', { cause: e });
    res.status(500).end();
  }
};
