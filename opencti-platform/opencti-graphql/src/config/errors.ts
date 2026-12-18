import { GraphQLError } from 'graphql';
import { AbortError } from 'node-fetch';

// region DOC CODE
// Doc codes are a stable contract, they identify a precise error.
// They are used to build the troubleshooting documentation links,
// to classify work errors in the UI and by the worker.
export const DOC_INSUFFICIENT_CONFIDENCE_LEVEL = 'INSUFFICIENT_CONFIDENCE_LEVEL';
export const DOC_INCORRECT_OBSERVABLE_FORMAT = 'INCORRECT_OBSERVABLE_FORMAT';
export const DOC_INCORRECT_INDICATOR_FORMAT = 'INCORRECT_INDICATOR_FORMAT';
export const DOC_INDICATOR_PATTERN_EXCLUDED = 'INDICATOR_PATTERN_EXCLUDED';
// End region DOC CODE

const CATEGORY_TECHNICAL = 'TECHNICAL';
const CATEGORY_BUSINESS = 'BUSINESS';

export const error = (type: string, message: string, data?: any) => {
  return new GraphQLError(message, { extensions: { code: type, data } });
};

const MUTED_ERROR = Symbol('mutedError');
type MuteableError = Error & { [MUTED_ERROR]?: boolean };
export const muteError = (e: MuteableError) => {
  e[MUTED_ERROR] = true;
  return e;
};

export const isMutedError = (e: MuteableError): boolean => e[MUTED_ERROR] === true;

// region TYPE_AUTH
export const AUTH_FAILURE = 'AUTH_FAILURE';
export const AuthenticationFailure = (reason?: string, data?: any) => error(AUTH_FAILURE, reason || 'Bad login or password', {
  http_status: 401,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const AUTH_REQUIRED = 'AUTH_REQUIRED';
export const AuthRequired = (data?: any) => error(AUTH_REQUIRED, 'You must be logged in to do this.', {
  http_status: 401,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const OTP_REQUIRED = 'OTP_REQUIRED';
export const OtpRequired = (data?: any) => error(OTP_REQUIRED, 'You must validate your account with 2FA.', {
  http_status: 401,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const PASSWORD_CHANGE_REQUIRED = 'PASSWORD_CHANGE_REQUIRED';
export const PasswordChangeRequired = (data?: any) => error(PASSWORD_CHANGE_REQUIRED, 'You must change your password before continuing.', {
  http_status: 403,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const LTS_REQUIRED_ACTIVATION = 'LTS_REQUIRED_ACTIVATION';
export const LtsRequiredActivation = (data?: any) => error(LTS_REQUIRED_ACTIVATION, 'You must activate your LTS license.', {
  http_status: 401,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const OTP_REQUIRED_ACTIVATION = 'OTP_REQUIRED_ACTIVATION';
export const OtpRequiredActivation = (data?: any) => error(OTP_REQUIRED_ACTIVATION, 'You must activate your account with 2FA.', {
  http_status: 401,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const FORBIDDEN_ACCESS = 'FORBIDDEN_ACCESS';
export const ForbiddenAccess = (message?: string, data?: any) => error(
  FORBIDDEN_ACCESS,
  message || 'You are not allowed to do this.',
  {
    http_status: 403,
    genre: CATEGORY_TECHNICAL,
    ...data,
  },
);

export const AUTH_ERRORS = [
  AUTH_FAILURE,
  AUTH_REQUIRED,
  OTP_REQUIRED,
  PASSWORD_CHANGE_REQUIRED,
  OTP_REQUIRED_ACTIVATION,
  FORBIDDEN_ACCESS,
];

// The refusal of a client that is not, or no longer, authenticated.
export const isAuthenticationError = (e: unknown): e is GraphQLError => {
  return e instanceof GraphQLError && AUTH_ERRORS.includes(e.extensions?.code as string);
};
// endregion

// region CATEGORY_TECHNICAL
export const DATABASE_ERROR = 'DATABASE_ERROR';
export const DatabaseError = (reason?: string, data?: any) => error(DATABASE_ERROR, reason || 'A database error has occurred', {
  http_status: 500,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

const FILESYSTEM_ERROR = 'FILESYSTEM_ERROR';
export const FilesystemError = (reason?: string, data?: any) => {
  return error(FILESYSTEM_ERROR, reason || 'A filesystem error has occurred', {
    http_status: 500,
    genre: CATEGORY_TECHNICAL,
    ...data,
  });
};

const COMPLEX_SEARCH_ERROR = 'COMPLEX_SEARCH_ERROR';
export const ComplexSearchError = (reason?: string, data?: any) => error(COMPLEX_SEARCH_ERROR, reason || 'A search error has occurred', {
  http_status: 500,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

const CONFIGURATION_ERROR = 'CONFIGURATION_ERROR';
export const ConfigurationError = (reason?: string, data?: any) => error(CONFIGURATION_ERROR, reason || 'A configuration error has occurred', {
  http_status: 500,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

export const UNKNOWN_ERROR = 'UNKNOWN_ERROR';
export const UnknownError = (reason?: string, data?: any) => error(UNKNOWN_ERROR, reason || 'An unknown error has occurred', {
  http_status: 500,
  genre: CATEGORY_TECHNICAL,
  ...data,
});

// A WebSocket subscription that could not start: the message is fixed, the cause is never sent to the client.
export const INTERNAL_SUBSCRIPTION_ERROR = 'INTERNAL_SUBSCRIPTION_ERROR';
export const InternalSubscriptionError = () => error(INTERNAL_SUBSCRIPTION_ERROR, 'The subscription could not be started', {
  http_status: 500,
  genre: CATEGORY_TECHNICAL,
});

export const ACCESS_REQUIRED = 'ACCESS_REQUIRED';
export const AccessRequiredError = (reason?: string, data?: any) => error(ACCESS_REQUIRED, reason || 'Access required', {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const UNSUPPORTED_ERROR = 'UNSUPPORTED_ERROR';
export const UnsupportedError = (reason?: string, data?: any) => error(UNSUPPORTED_ERROR, reason || 'Unsupported operation', {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const EngineShardsError = (data?: any) => error(DATABASE_ERROR, 'Engine execution fail, some shards are not available, please check your engine status', {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  ...data,
});

// noinspection JSUnusedGlobalSymbols
export const TECHNICAL_ERRORS = [
  DATABASE_ERROR,
  FILESYSTEM_ERROR,
  COMPLEX_SEARCH_ERROR,
  CONFIGURATION_ERROR,
  UNKNOWN_ERROR,
  UNSUPPORTED_ERROR,
  INTERNAL_SUBSCRIPTION_ERROR,
];
// endregion

// region CATEGORY_FUNCTIONAL
export const FUNCTIONAL_ERROR = 'FUNCTIONAL_ERROR';

export const FunctionalError = (reason?: string, data?: any) => error('FUNCTIONAL_ERROR', reason || 'Business validation', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const isFunctionalError = (e: unknown): e is GraphQLError => {
  return e instanceof GraphQLError && e.extensions?.code === FUNCTIONAL_ERROR;
};

export const ALREADY_DELETED_ERROR = 'ALREADY_DELETED_ERROR';
export const AlreadyDeletedError = (data?: any) => error(ALREADY_DELETED_ERROR, 'Already deleted elements', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const MISSING_REF_ERROR = 'MISSING_REFERENCE_ERROR';
export const MissingReferenceError = (data?: any) => error(MISSING_REF_ERROR, 'Element(s) not found', {
  http_status: 404,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const VALIDATION_ERROR = 'VALIDATION_ERROR';
export const ValidationError = (message: string, field?: string | number, data?: any) => error(VALIDATION_ERROR, message, {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  field,
  ...(data ?? {}),
});

// The errors that refuse what was asked (a functional, validation or unsupported error), not the transient failures of the platform: a lock timeout,
// an engine failure or an aborted request are business errors too, but asking again can succeed
const REFUSED_REQUEST_ERRORS = [FUNCTIONAL_ERROR, VALIDATION_ERROR, UNSUPPORTED_ERROR];
export const isRefusedRequestError = (e: unknown): e is GraphQLError => {
  return e instanceof GraphQLError && REFUSED_REQUEST_ERRORS.includes(e.extensions?.code as string);
};

// The caller sent an input that the platform cannot use (ex: unknown or malformed filter key).
// It is a mistake of the client, already reported in the response: not a platform failure.
export const BAD_USER_INPUT_ERROR = 'BAD_USER_INPUT_ERROR';
export const BadUserInputError = (reason: string, data?: any) => error(BAD_USER_INPUT_ERROR, reason, {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const RESOURCE_NOT_FOUND_ERROR = 'RESOURCE_NOT_FOUND';
export const ResourceNotFoundError = (reason?: string, data?: any) => error(RESOURCE_NOT_FOUND_ERROR, reason || 'Resource not found', {
  http_status: 404,
  ...data,
});

// LOCK_ERROR is the code of the error returned to the client (and retried by the workers).
// TYPE_LOCK_ERROR is the name of the internal abort error raised while waiting for the lock,
// checked by the callers to convert it into a LockTimeoutError.
export const LOCK_ERROR = 'LOCK_ERROR';
export const TYPE_LOCK_ERROR = 'ExecutionError';
export const LockTimeoutError = (data: any, reason?: string) => error(LOCK_ERROR, reason ?? 'Execution timeout, too many concurrent call on the same entities', {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  ...data,
});

// Thrown when some entries of a batch of PIR decisions were not applied: the entries of the sources listed in
// data.sourceIds (their ids as received) must be sent again.
export const PIR_BATCH_RETRY = 'PIR_BATCH_RETRY';
export const PirBatchRetryError = (data: any, reason?: string) => error(PIR_BATCH_RETRY, reason ?? 'Some PIR decisions were not applied, they must be retried', {
  http_status: 500,
  genre: CATEGORY_BUSINESS,
  ...data,
});

// Thrown when the caller (browser/proxy/connector) disconnects before an
// engine (e.g. Elasticsearch) call is even issued. This is NOT an engine
// failure: the engine is never reached, so it must not be logged/alerted on
// with the same severity as a real DATABASE_ERROR.
export const CLIENT_ABORT_ERROR = 'CLIENT_ABORT_ERROR';
export const ClientAbortError = (reason?: string, data?: any) => error(CLIENT_ABORT_ERROR, reason || 'Client disconnected before the operation completed', {
  http_status: 499, // Conventionally used (nginx) for "Client Closed Request"
  genre: CATEGORY_BUSINESS,
  ...data,
});

// Raw error of an engine call aborted because the caller disconnected. Covers both
// engine clients: node-fetch's AbortError (ElkClient) and OpenSearch's RequestAbortedError.
export const isClientAbortError = (err: any): boolean => {
  return err instanceof AbortError || err?.name === 'AbortError' || err?.name === 'RequestAbortedError';
};

// Whether a failure only means that the caller went away: either the raw engine error
// or the ClientAbortError it is wrapped into (see wrapEngineError in database/engine.ts).
export const isClientAbort = (err: any): boolean => {
  return err?.extensions?.code === CLIENT_ABORT_ERROR || isClientAbortError(err);
};

export const DRAFT_LOCKED_ERROR = 'DRAFT_LOCKED';
export const DraftLockedError = (reason?: string, data?: any) => error(DRAFT_LOCKED_ERROR, reason ?? 'Draft is in a locked state, no request can be done within this draft', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const WORK_NOT_ALIVE_ERROR = 'WORK_NOT_ALIVE';
export const WorkNotALiveError = () => error(WORK_NOT_ALIVE_ERROR, 'Work is no longer alive, no request can be done within the context of this work', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
});

// The frontend reads these codes to show its own translated message on the password screens
export const PASSWORD_REUSED = 'PASSWORD_REUSED';
export const PasswordReused = (data?: any) => error(PASSWORD_REUSED, 'This password has already been used recently. Please choose a different one.', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const PASSWORD_CHANGE_THROTTLED = 'PASSWORD_CHANGE_THROTTLED';
export const PasswordChangeThrottled = (data?: any) => error(PASSWORD_CHANGE_THROTTLED, 'Too many password change attempts. Please try again in a few minutes.', {
  http_status: 429,
  genre: CATEGORY_BUSINESS,
  ...data,
});

// The reset code ran out while the user was on the new-password step
export const PASSWORD_RESET_EXPIRED = 'PASSWORD_RESET_EXPIRED';
export const PasswordResetExpired = (data?: any) => error(PASSWORD_RESET_EXPIRED, 'Password reset code expired or not found. Please request a new one.', {
  http_status: 400,
  genre: CATEGORY_BUSINESS,
  ...data,
});

export const FUNCTIONAL_ERRORS = [
  FUNCTIONAL_ERROR,
  ALREADY_DELETED_ERROR,
  MISSING_REF_ERROR,
  VALIDATION_ERROR,
  RESOURCE_NOT_FOUND_ERROR,
  LOCK_ERROR,
  PIR_BATCH_RETRY,
  CLIENT_ABORT_ERROR,
  PASSWORD_REUSED,
  PASSWORD_CHANGE_THROTTLED,
  PASSWORD_RESET_EXPIRED,
];

// Errors caused by the input of the client, already returned to it: logged at info level
export const CLIENT_INPUT_ERRORS = [
  BAD_USER_INPUT_ERROR,
];
// endregion
