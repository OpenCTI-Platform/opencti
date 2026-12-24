import Ajv from 'ajv';
import { BUS_TOPICS } from '../../config/conf';
import { UnsupportedError, ValidationError } from '../../config/errors';
import { getEntitiesMapFromCache, getEntityFromCache } from '../../database/cache';
import { createEntity, deleteElementById, updateAttribute } from '../../database/middleware';
import { type EntityOptions, internalFindByIds, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { notify } from '../../database/redis';
import { isEmptyField } from '../../database/utils';
import { FilterMode } from '../../generated/graphql';
import type { EditInput, NotifierAddInput, NotifierConnector, NotifierTestInput, QueryNotifiersArgs } from '../../generated/graphql';
import { publishUserAction } from '../../listener/UserActionListener';
import { internalProcessNotification, normalizeWebhookHeaders } from '../../manager/publisherManager';
import { normalizeWebhookHeaderName } from './notifier-webhook';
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

export const validateNotifier = (notifier: { notifier_connector_id: string; notifier_configuration: string }) => {
  const notifierConnector = BUILTIN_NOTIFIERS_CONNECTORS[notifier.notifier_connector_id];
  if (isEmptyField(notifierConnector) || isEmptyField(notifierConnector.connector_schema)) {
    throw UnsupportedError('Invalid notifier connector', { id: notifier.notifier_connector_id });
  }
  // Connector Schema is valued, we have checked that before
  const validate = ajv.compile(JSON.parse(notifierConnector.connector_schema ?? '{}'));
  if (isEmptyField(notifier.notifier_configuration)) {
    throw UnsupportedError('This configuration is invalid', { configuration: notifier.notifier_configuration });
  }
  const parsedConfiguration = JSON.parse(notifier.notifier_configuration) as unknown;
  const isValidConfiguration = validate(parsedConfiguration);
  if (!isValidConfiguration) {
    throw UnsupportedError('This configuration is invalid', { configuration: notifier.notifier_configuration, errors: validate.errors });
  }
  if (notifier.notifier_connector_id === NOTIFIER_CONNECTOR_WEBHOOK) {
    const webhookConfiguration = parsedConfiguration as NOTIFIER_CONNECTOR_WEBHOOK_INTERFACE;
    verifyUri(webhookConfiguration.url);
    validateWebhookHeaders(webhookConfiguration.headers);
  }
};

// Store the webhook headers as they will be sent, validateNotifier accepts the forms they are normalized from
export const normalizeNotifierConfiguration = (notifier: { notifier_connector_id: string; notifier_configuration: string }) => {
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

export const notifierEdit = async (context: AuthContext, user: AuthUser, notifierId: string, input: EditInput[]) => {
  const getInputValue = (key: string) => input.find((n) => n.key === key)?.value[0] ?? '';
  const fieldsToValidate = {
    notifier_configuration: getInputValue('notifier_configuration'),
    notifier_connector_id: getInputValue('notifier_connector_id'),
  };
  validateNotifier(fieldsToValidate);
  const finalInput = input.map(({ key, value }) => {
    const item: { key: string; value: any } = { key, value };
    if (key === authorizedMembers.name) {
      item.value = (value ?? []).map((member) => {
        if (typeof member === 'string') {
          return { id: member, access_right: MEMBER_ACCESS_RIGHT_VIEW };
        }
        const restrictions = Array.isArray(member?.groups_restriction_ids) ? member.groups_restriction_ids : [];
        return { id: member?.id, access_right: MEMBER_ACCESS_RIGHT_VIEW, ...(restrictions.length > 0 ? { groups_restriction_ids: restrictions } : {}) };
      });
    }
    if (key === 'notifier_configuration') {
      item.value = [normalizeNotifierConfiguration(fieldsToValidate)];
    }
    return item;
  });
  const { element: updatedElem } = await updateAttribute<StoreEntityNotifier>(context, user, notifierId, ENTITY_TYPE_NOTIFIER, finalInput);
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

export const findAllNotifiers = (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntityNotifier> = {}) => {
  return fullEntitiesList<BasicStoreEntityNotifier>(context, user, [ENTITY_TYPE_NOTIFIER], { ...args, includeAuthorities: true });
};

// The name is not unique: every notifier that has exactly this name (the engine matches a name without its case)
export const findNotifiersByName = async (context: AuthContext, user: AuthUser, name: string) => {
  const notifiers = await findAllNotifiers(context, user, {
    filters: { mode: FilterMode.And, filters: [{ key: ['name'], values: [name] }], filterGroups: [] },
  });
  return notifiers.filter((notifier) => notifier.name === name);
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
