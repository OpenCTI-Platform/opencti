import Ajv from 'ajv';
import { BUS_TOPICS } from '../../config/conf';
import { FunctionalError, LockTimeoutError, TYPE_LOCK_ERROR, ValidationError } from '../../config/errors';
import { getEntitiesMapFromCache, getEntityFromCache } from '../../database/cache';
import { createEntity, deleteElementById, updateAttribute } from '../../database/middleware';
import { internalFindByIds, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { notify } from '../../database/redis';
import { isEmptyField } from '../../database/utils';
import { EditOperation } from '../../generated/graphql';
import type { EditInput, NotifierAddInput, NotifierConnector, NotifierTestInput, QueryNotifiersArgs } from '../../generated/graphql';
import { publishUserAction } from '../../listener/UserActionListener';
import { lockResources } from '../../lock/master-lock';
import { internalProcessNotification, normalizeWebhookHeaderName, normalizeWebhookHeaders } from '../../manager/publisherManager';
import { getInstanceIds } from '../../schema/identifier';
import { ENTITY_TYPE_CONNECTOR, ENTITY_TYPE_SETTINGS, ENTITY_TYPE_USER } from '../../schema/internalObject';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext, AuthUser } from '../../types/user';
import { MEMBER_ACCESS_RIGHT_VIEW, SYSTEM_USER } from '../../utils/access';
import { now } from '../../utils/format';
import { buildMockNotificationInput } from '../../utils/publisher-mock';
import { verifyUri } from '../../utils/uriDenyList';
import {
  BUILTIN_NOTIFIERS_CONNECTORS,
  DEFAULT_TEAM_DIGEST_MESSAGE,
  DEFAULT_TEAM_MESSAGE,
  NOTIFIER_CONNECTOR_EMAIL,
  NOTIFIER_CONNECTOR_UI,
  NOTIFIER_CONNECTOR_WEBHOOK,
  STATIC_NOTIFIERS,
} from './notifier-statics';
import type { NOTIFIER_CONNECTOR_WEBHOOK_INTERFACE } from './notifier-statics';
import type { BasicStoreEntityNotifier, StoreEntityNotifier } from './notifier-types';
import { ENTITY_TYPE_NOTIFIER } from './notifier-types';
import { authorizedMembers } from '../../schema/attribute-definition';

const ajv = new Ajv();

// Validation errors reach the client, the others are masked when error details are hidden.
// The configuration is never put in an error: it can hold credentials, and errors are logged
const invalidConfigurationError = (data?: any) => ValidationError('This configuration is invalid', 'notifier_configuration', data);

const parseNotifierConfiguration = (configuration: string): unknown => {
  try {
    return JSON.parse(configuration);
  } catch {
    throw invalidConfigurationError();
  }
};

// The URL as the HTTP client resolves it, so the deny list checks the host the webhook is sent to
const parseWebhookUrl = (url: string) => {
  try {
    const parsedUrl = new URL(url);
    if (['http:', 'https:'].includes(parsedUrl.protocol)) {
      return parsedUrl;
    }
  } catch {
    // Not an URL, rejected below
  }
  throw ValidationError('The webhook URL must be an http or https URL', 'notifier_configuration');
};

// What the HTTP client accepts, checked once normalized so a header copied from a curl command is accepted.
// The notifier form does not validate the schema (see NotifierValidator.js), so these checks live here.
const WEBHOOK_HEADER_NAME_REGEX = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const WEBHOOK_HEADER_VALUE_REGEX = /^[\t\x20-\x7e\x80-\xff]*$/;

const validateWebhookHeaders = (headers: NOTIFIER_CONNECTOR_WEBHOOK_INTERFACE['headers'] | undefined) => {
  (headers ?? []).forEach((header) => {
    const name = normalizeWebhookHeaderName(header.attribute);
    if (!WEBHOOK_HEADER_NAME_REGEX.test(name) || !WEBHOOK_HEADER_VALUE_REGEX.test(header.value.trim())) {
      throw ValidationError(`Invalid webhook header ${JSON.stringify(name)}`, 'notifier_configuration');
    }
  });
};

const validateNotifier = (notifier: { notifier_connector_id: string; notifier_configuration: string }) => {
  const notifierConnector = BUILTIN_NOTIFIERS_CONNECTORS[notifier.notifier_connector_id];
  if (isEmptyField(notifierConnector) || isEmptyField(notifierConnector.connector_schema)) {
    throw ValidationError('Invalid notifier connector', 'notifier_connector_id', { id: notifier.notifier_connector_id });
  }
  // Connector Schema is valued, we have checked that before
  const validate = ajv.compile(JSON.parse(notifierConnector.connector_schema ?? '{}'));
  if (isEmptyField(notifier.notifier_configuration)) {
    throw invalidConfigurationError();
  }
  const parsedConfiguration = parseNotifierConfiguration(notifier.notifier_configuration);
  const isValidConfiguration = validate(parsedConfiguration);
  if (!isValidConfiguration) {
    throw invalidConfigurationError({ errors: validate.errors });
  }
  if (notifier.notifier_connector_id === NOTIFIER_CONNECTOR_WEBHOOK) {
    const webhookConfiguration = parsedConfiguration as NOTIFIER_CONNECTOR_WEBHOOK_INTERFACE;
    // The origin keeps the scheme, so the port of an https URL is the one the deny list compares
    verifyUri(parseWebhookUrl(webhookConfiguration.url).origin);
    validateWebhookHeaders(webhookConfiguration.headers);
  }
};

// Store the webhook headers as they will be sent, validateNotifier accepts the forms they are normalized from
const normalizeNotifierConfiguration = (notifier: { notifier_connector_id: string; notifier_configuration: string }) => {
  if (notifier.notifier_connector_id !== NOTIFIER_CONNECTOR_WEBHOOK) {
    return notifier.notifier_configuration;
  }
  const webhookConfiguration = JSON.parse(notifier.notifier_configuration) as NOTIFIER_CONNECTOR_WEBHOOK_INTERFACE;
  if (!webhookConfiguration.headers) {
    return notifier.notifier_configuration;
  }
  return JSON.stringify({ ...webhookConfiguration, headers: normalizeWebhookHeaders(webhookConfiguration.headers) });
};

export const addNotifier = async (context: AuthContext, user: AuthUser, notifier: NotifierAddInput): Promise<BasicStoreEntityNotifier> => {
  validateNotifier(notifier);
  const notifierToCreate = {
    ...notifier,
    notifier_configuration: normalizeNotifierConfiguration(notifier),
    created: now(),
    updated: now(),
    authorized_authorities: ['SETTINGS_SETCUSTOMIZATION'],
  };
  const created = await createEntity(context, user, notifierToCreate, ENTITY_TYPE_NOTIFIER);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'administration',
    message: `creates notifier \`${created.name}\` for connector  \`${created.notifier_connector_id}\``,
    context_data: { id: created.id, entity_type: ENTITY_TYPE_NOTIFIER, input: created },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_NOTIFIER].ADDED_TOPIC, created, user);
};

export const notifierGet = (context: AuthContext, user: AuthUser, notifierId: string): BasicStoreEntityNotifier => {
  return storeLoadById(context, user, notifierId, ENTITY_TYPE_NOTIFIER) as unknown as BasicStoreEntityNotifier;
};

type EditedNotifier = { notifier_connector_id: string; notifier_configuration: string };

const buildNotifierEditInput = (input: EditInput[], editedNotifier?: EditedNotifier) => input.map(({ key, value }) => {
  const item: { key: string; value: any } = { key, value };
  if (key === authorizedMembers.name) {
    item.value = (value ?? []).map((id) => ({ id, access_right: MEMBER_ACCESS_RIGHT_VIEW }));
  }
  if (key === 'notifier_configuration' && editedNotifier) {
    item.value = [normalizeNotifierConfiguration(editedNotifier)];
  }
  return item;
});

// An edited connector or configuration is validated along with the stored one it goes with.
// Read, validated and written under the lock of the notifier: a concurrent edit of the other one
// would otherwise be validated against a stale value, and leave a configuration its connector rejects.
// The lock is taken outside of any draft: a notifier is an internal object, written live even from a draft
const updateNotifierConnectorOrConfiguration = async (
  context: AuthContext,
  user: AuthUser,
  notifierId: string,
  input: EditInput[],
  connectorInput: EditInput | undefined,
  configurationInput: EditInput | undefined,
) => {
  const notifier = await storeLoadById<BasicStoreEntityNotifier>(context, user, notifierId, ENTITY_TYPE_NOTIFIER);
  if (!notifier) {
    throw FunctionalError('Cant find element to update', { id: notifierId, type: ENTITY_TYPE_NOTIFIER });
  }
  const participantIds = getInstanceIds(notifier);
  let lock;
  try {
    lock = await lockResources(participantIds);
    const current = await storeLoadById<BasicStoreEntityNotifier>(context, user, notifierId, ENTITY_TYPE_NOTIFIER);
    if (!current) {
      throw FunctionalError('Cant find element to update', { id: notifierId, type: ENTITY_TYPE_NOTIFIER });
    }
    const editedNotifier = {
      notifier_connector_id: connectorInput ? connectorInput.value?.[0] ?? '' : current.notifier_connector_id,
      notifier_configuration: configurationInput ? configurationInput.value?.[0] ?? '' : current.notifier_configuration,
    };
    validateNotifier(editedNotifier);
    // The lock already held is passed on: the update would otherwise wait for it.
    // The update only watches the locks it takes itself, so a lost lock is checked here, before writing
    const finalInput = buildNotifierEditInput(input, editedNotifier);
    lock.signal.throwIfAborted();
    return await updateAttribute<StoreEntityNotifier>(context, user, notifierId, ENTITY_TYPE_NOTIFIER, finalInput, { locks: participantIds });
  } catch (err: any) {
    if (err.name === TYPE_LOCK_ERROR) {
      throw LockTimeoutError({ participantIds });
    }
    throw err;
  } finally {
    if (lock) await lock.unlock();
  }
};

export const notifierEdit = async (context: AuthContext, user: AuthUser, notifierId: string, input: EditInput[]) => {
  const connectorInputs = input.filter(({ key }) => key === 'notifier_connector_id');
  const configurationInputs = input.filter(({ key }) => key === 'notifier_configuration');
  // Only one would be validated, while all of them would be written
  if (connectorInputs.length > 1) {
    throw ValidationError('The notifier connector can only be edited once per request', 'notifier_connector_id');
  }
  if (configurationInputs.length > 1) {
    throw ValidationError('The notifier configuration can only be edited once per request', 'notifier_configuration');
  }
  // A remove would empty the validated value, an add makes no sense on these single values
  if ([...connectorInputs, ...configurationInputs].some(({ operation }) => operation && operation !== EditOperation.Replace)) {
    throw ValidationError('The notifier connector and configuration can only be replaced', connectorInputs.length > 0 ? 'notifier_connector_id' : 'notifier_configuration');
  }
  const [connectorInput] = connectorInputs;
  const [configurationInput] = configurationInputs;
  const { element: updatedElem } = connectorInput || configurationInput
    ? await updateNotifierConnectorOrConfiguration(context, user, notifierId, input, connectorInput, configurationInput)
    : await updateAttribute<StoreEntityNotifier>(context, user, notifierId, ENTITY_TYPE_NOTIFIER, buildNotifierEditInput(input));
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for notifier \`${updatedElem.name}\``,
    context_data: { id: notifierId, entity_type: ENTITY_TYPE_NOTIFIER, input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_NOTIFIER].EDIT_TOPIC, updatedElem, user);
};

export const notifierDelete = async (context: AuthContext, user: AuthUser, triggerId: string) => {
  const element = await deleteElementById(context, user, triggerId, ENTITY_TYPE_NOTIFIER);
  await notify(BUS_TOPICS[ENTITY_TYPE_NOTIFIER].DELETE_TOPIC, element, user);
  return triggerId;
};

export const notifiersFind = (context: AuthContext, user: AuthUser, opts: QueryNotifiersArgs) => {
  return pageEntitiesConnection<BasicStoreEntityNotifier>(context, user, [ENTITY_TYPE_NOTIFIER], { ...opts, includeAuthorities: true });
};

export const getNotifiers = async (context: AuthContext, user: AuthUser, ids: string[] = []) => {
  const cacheNotifiers = await getEntitiesMapFromCache(context, user, ENTITY_TYPE_NOTIFIER);
  const missingIds = ids.filter((id) => !cacheNotifiers.has(id));
  const notifiers = await internalFindByIds(context, user, missingIds, { type: ENTITY_TYPE_NOTIFIER }) as StoreEntityNotifier[];
  const staticNotifiers = STATIC_NOTIFIERS.filter(({ id }) => missingIds.includes(id));
  return [
    ...(ids.filter((id) => cacheNotifiers.has(id)).map((id) => cacheNotifiers.get(id) as BasicStoreEntityNotifier)),
    ...notifiers,
    ...staticNotifiers,
  ] as BasicStoreEntityNotifier[];
};

export const usableNotifiers = async (context: AuthContext, user: AuthUser) => {
  const notifiers = await fullEntitiesList<BasicStoreEntityNotifier>(context, user, [ENTITY_TYPE_NOTIFIER], { includeAuthorities: true });
  return [...notifiers, ...STATIC_NOTIFIERS].sort((a, b) => {
    if (a.name < b.name) return -1;
    if (a.name > b.name) return 1;
    return 0;
  });
};

export const getNotifierConnector = (context: AuthContext, user: AuthUser, connectorId: string): NotifierConnector | Promise<BasicStoreEntityNotifier> => {
  const builtIn = BUILTIN_NOTIFIERS_CONNECTORS[connectorId];
  if (builtIn) {
    return builtIn;
  }
  if ([NOTIFIER_CONNECTOR_UI, NOTIFIER_CONNECTOR_EMAIL].includes(connectorId)) {
    return { id: connectorId, name: 'Platform' };
  }
  return storeLoadById<BasicStoreEntityNotifier>(context, user, connectorId, ENTITY_TYPE_CONNECTOR);
};

export const initDefaultNotifiers = (context: AuthContext) => {
  return Promise.all([DEFAULT_TEAM_MESSAGE, DEFAULT_TEAM_DIGEST_MESSAGE].map((notifier) => addNotifier(context, SYSTEM_USER, notifier)));
};

export const testNotifier = async (context: AuthContext, user: AuthUser, notifier: NotifierTestInput) => {
  // A notifier test issues an outbound request on demand with an inline configuration: never from a service account.
  if (user.user_service_account) {
    return 'Cannot test a notifier with a service account';
  }
  try {
    validateNotifier(notifier);
  } catch (error: any) {
    return error.data ? error.data.reason : error.message;
  }
  const usersFromCache = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const settings = await getEntityFromCache<BasicStoreSettings>(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
  const mockInput = buildMockNotificationInput(notifier.notifier_test_id);
  if (!mockInput) {
    return `Unknown test notification ${notifier.notifier_test_id}`;
  }
  const { notificationMap, triggers, notifications } = mockInput;
  return internalProcessNotification(
    context,
    settings,
    notificationMap,
    {
      user_id: user.id,
      user_email: user.user_email,
      user_service_account: user.user_service_account ? user.user_service_account : false,
      notifiers: [],
    },
    notifier,
    notifications,
    triggers,
    usersFromCache,
  ).catch((error) => {
    return error.message;
  });
};
