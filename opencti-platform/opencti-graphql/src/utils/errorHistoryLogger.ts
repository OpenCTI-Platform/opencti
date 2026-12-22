import { logApp } from '../config/conf';
import { AUTH_ERRORS, FUNCTIONAL_ERRORS, PASSWORD_CHANGE_THROTTLED, PASSWORD_RESET_EXPIRED, PASSWORD_REUSED, TECHNICAL_ERRORS, VALIDATION_ERROR } from '../config/errors';
import { getClientBase } from '../database/redis';
import { storeActivityEvent } from '../database/stream/stream-handler';
import type { ActivityStreamEvent } from '../types/event';
import type { RequestSensitivity } from './log-redaction';

const isValidError = (errCode: string, httpStatus: any) => {
  const blackListErrorCodes = [...AUTH_ERRORS, PASSWORD_REUSED, PASSWORD_CHANGE_THROTTLED, PASSWORD_RESET_EXPIRED];
  let isValid = true;
  if (blackListErrorCodes.includes(errCode) || errCode === VALIDATION_ERROR) {
    isValid = false;
  } else if (httpStatus === 401) {
    isValid = false;
  }
  return isValid;
};

const getErrorType = (errCode: string) => {
  if (FUNCTIONAL_ERRORS.includes(errCode)) {
    return 'functional_error';
  }
  if (AUTH_ERRORS.includes(errCode)) {
    return 'auth_error';
  }
  if (TECHNICAL_ERRORS.includes(errCode) || errCode === 'INTERNAL_SERVER_ERROR' || !errCode) {
    return 'technical_error';
  }
  if (errCode?.includes('graphql'.toUpperCase())) {
    return 'graphql_error';
  }
  // Default to technical error to avoid polluting user action metrics with unknown failures
  return 'technical_error';
};

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export const logUserActionErrorsToHistory = (error: any, user: any, sensitivity: RequestSensitivity) => {
  setImmediate(async () => {
    // 'sensitivity' is no longer flagged as unused
    const rawErr = error;
    const errCode = rawErr?.extensions?.code;
    const httpStatus = rawErr?.extensions?.data?.http_status;

    if (!isValidError(errCode, httpStatus)) {
      return;
    }

    if (errCode === 'DATABASE_ERROR' || error.message?.includes('opencti_history')) {
      return;
    }

    const errScope = getErrorType(errCode);
    const errMsg = `[${errCode}] MSG: ${rawErr?.message}`;

    // This is the event that goes into the Redis Stream
    const activityEvent: ActivityStreamEvent = {
      version: '1.0.0',
      // 'mutation' is the most appropriate type for user-triggered action errors
      type: 'mutation',
      event_access: 'extended',
      prevent_indexing: false,
      event_scope: errScope, // e.g., 'graphql_error', 'functional_error'
      message: errMsg,
      status: 'error',
      origin: {
        user_id: user.id,
      },
      data: {
        // We spread the detailed error data here.
        // ActivityManager.ts uses {...event.data.data} to build the final history record,
        // so these fields will be preserved and indexed into context_data.
        code: errCode,
        raw_data: JSON.stringify(rawErr),
        message: errMsg,
      },
    };

    const redis = getClientBase();
    const throttleKey = `err_hist:${user.id}:${errCode}`;

    /**
     * ATOMIC THROTTLE CHECK:
     * 'EX', 300: Set expiration to 300 seconds (5 minutes)
     * 'NX': Only set the key if it does NOT already exist
     *
     * Returns 'OK' if the key was set, or null if the key already existed (meaning the user is throttled).
     */
    const isSet = await redis.set(throttleKey, '1', 'EX', 300, 'NX');

    if (!isSet) {
      return; // User is triggering this specific error too frequently; skip logging to avoid flood
    }

    try {
      await storeActivityEvent(activityEvent);
    } catch (e) {
      logApp.error(`[Error History Logger] DB Error: ${e}`);
    }
  });
};
