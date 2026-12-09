import { getHeapStatistics } from 'node:v8';
import { promisify } from 'node:util';
import { gunzip as gunzipCallback, gzip as gzipCallback } from 'node:zlib';
import { buffer as streamToBuffer } from 'node:stream/consumers';
import nconf from 'nconf';
import ipaddr from 'ipaddr.js';
import { rawUploadWithMetadata, deleteFileFromStorage, getFileMetadata } from '../database/raw-file-storage';
import { createEntity, fullEntitiesOrRelationsList, loadEntity, patchAttribute, updateAttribute } from '../database/middleware';
import conf, {
  ACCOUNT_STATUSES,
  booleanConf,
  BUS_TOPICS,
  ENABLED_DEMO_MODE,
  ENABLED_FEATURE_FLAGS,
  getBaseUrl,
  PLATFORM_BUILD_COMMIT,
  PLATFORM_VERSION,
  PLAYGROUND_ENABLED,
} from '../config/conf';
import { delEditContext, getRedisVersion, notify, setEditContext } from '../database/redis';
import { isRuntimeSortEnable, searchEngineVersion } from '../database/engine';
import { getRabbitMQVersion } from '../database/rabbitmq';
import { ENTITY_TYPE_GROUP, ENTITY_TYPE_ROLE, ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import {
  BYPASS,
  isUserHasCapability,
  SETTINGS_SET_ACCESSES,
  SETTINGS_SETAUTH,
  SETTINGS_SETCUSTOMIZATION,
  SETTINGS_SETMANAGEXTMHUB,
  SETTINGS_SETPARAMETERS,
  SETTINGS_SECURITYACTIVITY,
  SYSTEM_USER,
} from '../utils/access';
import { storeLoadById } from '../database/middleware-loader';
import { publishUserAction } from '../listener/UserActionListener';
import { getEntitiesListFromCache, getEntityFromCache } from '../database/cache';
import { now } from '../utils/format';
import { generateInternalId, generateStandardId } from '../schema/identifier';
import { ForbiddenAccess, FunctionalError, UnsupportedError } from '../config/errors';
import { isEmptyField, isNotEmptyField } from '../database/utils';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../schema/stixMetaObject';
import { decodeLicensePem, getEnterpriseEditionInfo } from '../modules/settings/licensing';
import { isEnterpriseEditionFromSettings } from '../enterprise-edition/ee';
import { getClusterInformation } from '../database/cluster-module';
import { completeXTMHubDataForRegistration } from '../utils/settings.helper';
import { XTM_ONE_CHATBOT_URL } from '../http/httpChatbotProxy';
import { findById as findThemeById } from '../modules/theme/theme-domain';
import { buildAvailableProviders } from './setting-auth';
import { LOCAL_AUTH_LOCKOUT_KEYS } from './local-auth-lockout-defaults';
import { CguStatus, PlatformEeSource } from '../generated/graphql';
import { checkDateDisplayInput } from '../utils/dateDisplay';
import { checkPolicyAcceptsAdminPassword } from '../modules/user/user-domain';
import { checkLoginHistoryCountEdit, LOGIN_HISTORY_SETTING } from '../modules/user/user-login-history';
import { getXtmOneRegistrationVersion, refreshXtmLicenseProof } from '../modules/xtm/one/xtm-one';

export const getMemoryStatistics = () => {
  return { ...process.memoryUsage(), ...getHeapStatistics() };
};

// OpenCRQ instance URL (XTM__OPENCRQ_URL). XTM__OPENGRC_URL, the former product name, is read as a deprecated fallback.
export const getOpenCrqUrl = () => {
  const opencrqUrl = nconf.get('xtm:opencrq_url');
  if (isNotEmptyField(opencrqUrl)) return opencrqUrl;
  const deprecatedOpenGrcUrl = nconf.get('xtm:opengrc_url');
  return isNotEmptyField(deprecatedOpenGrcUrl) ? deprecatedOpenGrcUrl : '';
};

export const getApplicationInfo = () => ({
  version: PLATFORM_VERSION,
  build_commit: PLATFORM_BUILD_COMMIT,
  debugStats: {}, // Lazy loaded
});

export const getApplicationDependencies = async (context) => {
  return [
    { name: 'Search engine', version: searchEngineVersion().then((v) => `${v.platform} - ${v.version}`) },
    { name: 'RabbitMQ', version: getRabbitMQVersion(context) },
    { name: 'Redis', version: getRedisVersion() },
    { name: 'XTM-One', version: getXtmOneRegistrationVersion() }, // Do not change this, client relies on the name to activate feature
  ];
};

const getAIEndpointType = () => {
  if (isEmptyField(nconf.get('ai:endpoint'))) {
    return '';
  }
  if (nconf.get('ai:endpoint').includes('filigran.io')) {
    return 'Filigran';
  }
  return 'Custom';
};

const getProtectedMarkingsIdsByNames = async (context, user, names) => {
  if (!names || names.length === 0) {
    return [];
  }
  const entities = await getEntitiesListFromCache(context, user, ENTITY_TYPE_MARKING_DEFINITION);
  const filteredEntities = entities.filter((entity) => names.includes(entity.definition));
  return filteredEntities.map((entity) => entity.standard_id);
};

const getStandardIdsByNames = (entityType, names) => {
  if (!names || names.length === 0) {
    return [];
  }
  return names.map((name) => generateStandardId(entityType, { name }));
};

export const getProtectedSensitiveConfig = async (context, user) => {
  return {
    enabled: booleanConf('protected_sensitive_config:enabled', false),
    markings: {
      enabled: booleanConf('protected_sensitive_config:markings:enabled', false),
      protected_ids: await getProtectedMarkingsIdsByNames(context, user, nconf.get('protected_sensitive_config:markings:protected_definitions') ?? []),
    },
    groups: {
      enabled: booleanConf('protected_sensitive_config:groups:enabled', false),
      protected_ids: getStandardIdsByNames(ENTITY_TYPE_GROUP, nconf.get('protected_sensitive_config:groups:protected_names') ?? []),
    },
    roles: {
      enabled: booleanConf('protected_sensitive_config:roles:enabled', false),
      protected_ids: getStandardIdsByNames(ENTITY_TYPE_ROLE, nconf.get('protected_sensitive_config:roles:protected_names') ?? []),
    },
    rules: {
      enabled: booleanConf('protected_sensitive_config:rules:enabled', false),
      protected_ids: [],
    },
    ce_ee_toggle: {
      enabled: booleanConf('protected_sensitive_config:ce_ee_toggle:enabled', false),
      protected_ids: [],
    },
    connector_reset: {
      enabled: booleanConf('protected_sensitive_config:connector_reset:enabled', false),
      protected_ids: [],
    },
    file_indexing: {
      enabled: booleanConf('protected_sensitive_config:file_indexing:enabled', false),
      protected_ids: [],
    },
    platform_organization: {
      enabled: booleanConf('protected_sensitive_config:platform_organization:enabled', false),
      protected_ids: [],
    },
  };
};

export const getSettingsFromDatabase = async (context) => {
  return await loadEntity(context, SYSTEM_USER, [ENTITY_TYPE_SETTINGS]);
};

export const getSettings = async (context) => {
  const platformSettings = await getSettingsFromDatabase(context);
  const clusterInfo = await getClusterInformation();
  await refreshXtmLicenseProof();
  const eeInfo = getEnterpriseEditionInfo(platformSettings);
  const platformTheme = await findThemeById(context, SYSTEM_USER, platformSettings.platform_theme);

  return {
    ...platformSettings,
    platform_url: getBaseUrl(context.req),
    platform_enterprise_edition: eeInfo,
    valid_enterprise_edition: eeInfo.license_validated,
    platform_providers: buildAvailableProviders(platformSettings),
    platform_user_statuses: Object.entries(ACCOUNT_STATUSES).map(([k, v]) => ({ status: k, message: v })),
    platform_cluster: clusterInfo.info,
    platform_demo: ENABLED_DEMO_MODE,
    platform_modules: clusterInfo.modules,
    platform_reference_attachment: conf.get('app:reference_attachment'),
    // Deprecated: kept in the GraphQL schema for API backward-compatibility, no longer configurable.
    platform_map_tile_server_dark: null,
    platform_map_tile_server_light: null,
    platform_openaev_url: nconf.get('xtm:openaev_url'),
    platform_opencrq_url: getOpenCrqUrl(),
    // Deprecated: OpenGRC is the former name of OpenCRQ, kept for API backward-compatibility.
    platform_opengrc_url: getOpenCrqUrl(),
    platform_xtmhub_url: nconf.get('xtm:xtmhub_url'),
    platform_ai_type: `${getAIEndpointType()} ${nconf.get('ai:type')}`,
    platform_ai_model: nconf.get('ai:model'),
    platform_ai_has_token: !!isNotEmptyField(nconf.get('ai:token')),
    platform_theme: platformTheme,
    platform_trash_enabled: nconf.get('app:trash:enabled') ?? true,
    platform_bootstrap_wizard_enabled: nconf.get('app:bootstrap_wizard:enabled') ?? true,
    platform_translations: nconf.get('app:translations') ?? '{}',
    filigran_chatbot_ai_url: XTM_ONE_CHATBOT_URL,
    platform_feature_flags: [
      { id: 'RUNTIME_SORTING', enable: isRuntimeSortEnable() },
      ...(ENABLED_FEATURE_FLAGS.map((feature) => ({ id: feature, enable: true }))),
    ],
    playground_enabled: PLAYGROUND_ENABLED,
  };
};

export const getPublicSettings = async (context) => {
  const { platform_enterprise_edition, ...settings } = await getSettings(context);
  return {
    ...settings,
    platform_enterprise_edition_license_validated: platform_enterprise_edition.license_validated,
  };
};

export const addSettings = async (context, user, settings) => {
  const created = await createEntity(context, user, settings, ENTITY_TYPE_SETTINGS);
  return notify(BUS_TOPICS.Settings.ADDED_TOPIC, created, user);
};

export const settingsCleanContext = async (context, user, settingsId) => {
  await delEditContext(user, settingsId);
  const settings = await storeLoadById(context, user, settingsId, ENTITY_TYPE_SETTINGS);
  return await notify(BUS_TOPICS.Settings.EDIT_TOPIC, settings, user);
};

export const settingsEditContext = async (context, user, settingsId, input) => {
  await setEditContext(user, settingsId, input);
  const settings = await storeLoadById(context, user, settingsId, ENTITY_TYPE_SETTINGS);
  return await notify(BUS_TOPICS.Settings.EDIT_TOPIC, settings, user);
};

const PUBLIC_SETTINGS_KEYS = [
  'platform_theme',
  'platform_theme_dark_background',
  'platform_theme_dark_paper',
  'platform_theme_dark_nav',
  'platform_theme_dark_primary',
  'platform_theme_dark_secondary',
  'platform_theme_dark_accent',
  'platform_theme_dark_logo',
  'platform_theme_dark_logo_collapsed',
  'platform_theme_dark_logo_login',
  'platform_theme_light_background',
  'platform_theme_light_paper',
  'platform_theme_light_nav',
  'platform_theme_light_primary',
  'platform_theme_light_secondary',
  'platform_theme_light_accent',
  'platform_theme_light_logo',
  'platform_theme_light_logo_collapsed',
  'platform_theme_light_logo_login',
  'platform_translations',
];

const SETTINGS_SET_ACCESS_KEYS = [
  'platform_organization',
  'view_all_users',
  'otp_mandatory',
  'password_policy_min_length',
  'password_policy_max_length',
  'password_policy_min_symbols',
  'password_policy_min_numbers',
  'password_policy_min_words',
  'password_policy_min_lowercase',
  'password_policy_min_uppercase',
  'password_policy_validity_days',
  'smtp_configuration',
];

const SETTINGS_SET_PARAMETERS_KEYS = [
  'filigran_chatbot_ai_cgu_status',
  'platform_ai_enabled',
  'platform_title',
  'platform_favicon',
  'platform_email',
  'platform_language',
  'platform_date_format',
  'platform_time_format',
  'platform_whitemark',
  'platform_login_message',
  'platform_banner_text',
  'platform_banner_level',
  'platform_consent_message',
  'platform_consent_confirm_text',
  'platform_no_access_message',
  'platform_session_idle_timeout',
  'platform_session_timeout',
  'platform_session_max_concurrent',
  'platform_login_history_count',
  'analytics_google_analytics_v4',
  'enterprise_license',
  'platform_trash_enabled',
  'platform_reference_attachment',
];

const SETTINGS_SET_CUSTOMIZATION_KEYS = [
  'platform_notifier_auto_trigger_assignee',
];

const SETTINGS_SET_MANAGE_XTMHUB_KEYS = [
  'xtm_hub_token',
  'xtm_hub_registration_user_id',
  'xtm_hub_last_connectivity_check',
  'xtm_hub_registration_date',
  'xtm_hub_registration_user_name',
  'xtm_hub_registration_status',
  'xtm_hub_should_send_connectivity_email',
  'xtm_hub_backend_is_reachable',
  'xtm_hub_available_news_feed_types',
];

const SETTINGS_SECURITY_ACTIVITY_KEYS = [
  'activity_listeners_ids',
];

const SETTINGS_SET_AUTH_KEYS = [
  'headers_auth',
  'local_auth',
  'cert_auth',
  'platform_ip_whitelist',
  'platform_ip_whitelist_enabled',
  'platform_ip_whitelist_exclusion_ids',
];

const ALLOWED_SETTINGS_KEYS_BY_CAPABILITY = {
  [SETTINGS_SET_ACCESSES]: SETTINGS_SET_ACCESS_KEYS,
  [SETTINGS_SETPARAMETERS]: SETTINGS_SET_PARAMETERS_KEYS,
  [SETTINGS_SETCUSTOMIZATION]: SETTINGS_SET_CUSTOMIZATION_KEYS,
  [SETTINGS_SETMANAGEXTMHUB]: SETTINGS_SET_MANAGE_XTMHUB_KEYS,
  [SETTINGS_SECURITYACTIVITY]: SETTINGS_SECURITY_ACTIVITY_KEYS,
  [SETTINGS_SETAUTH]: SETTINGS_SET_AUTH_KEYS,
};

const buildAuthorizedSettingsKeys = (user) => {
  const allowed = new Set(PUBLIC_SETTINGS_KEYS);
  Object.entries(ALLOWED_SETTINGS_KEYS_BY_CAPABILITY).forEach(([capability, keys]) => {
    if (isUserHasCapability(user, capability)) {
      keys.forEach((key) => allowed.add(key));
    }
  });
  return allowed;
};

// The bootstrap status is written by setPlatformBootstrapStatus only, whatever the capabilities of the caller
const PLATFORM_BOOTSTRAP_STATUS_KEY = 'platform_bootstrap_status';
const PLATFORM_BOOTSTRAP_STATUSES = ['pending', 'completed'];

// Only the XTM Hub enrollment writes them, whatever the capabilities of the caller:
// another version would sign with a key XTM Hub does not hold
const XTM_HUB_KEY_SETTINGS_KEYS = ['xtm_hub_key_version', 'xtm_hub_key_enrolled_at'];

export const settingsEditField = async (context, user, settingsId, input) => {
  if (input.some((i) => i.key === PLATFORM_BOOTSTRAP_STATUS_KEY)) {
    throw ForbiddenAccess('The platform bootstrap status cannot be edited');
  }
  if (input.some((i) => XTM_HUB_KEY_SETTINGS_KEYS.includes(i.key))) {
    throw ForbiddenAccess('The XTM Hub key settings cannot be edited');
  }
  // Only updateLocalAuth writes it: it checks the bounds and removes the hashes no longer needed
  if (input.some((i) => i.key === 'password_policy_history_count')) {
    throw FunctionalError('The password history count can only be changed with the local authentication settings');
  }
  // A removed value would read as enabled again: like the other local authentication settings, even BYPASS cannot patch it here
  if (input.some((i) => i.key === 'api_basic_auth_enabled')) {
    throw FunctionalError('The API Basic authentication can only be changed with the local authentication settings');
  }
  const hasBypassCapability = isUserHasCapability(user, BYPASS);
  const hasSetXTMHubCapability = isUserHasCapability(user, SETTINGS_SETMANAGEXTMHUB) || hasBypassCapability;
  const allowedKeys = buildAuthorizedSettingsKeys(user);
  const unauthorizedKeys = [...new Set(input
    .map((i) => i.key)
    .filter((key) => !allowedKeys.has(key)))];
  if (!hasBypassCapability && unauthorizedKeys.length > 0) {
    throw ForbiddenAccess('You are not allowed to edit some settings fields.', { unauthorizedKeys });
  }
  // The lockout policy is only edited through updateLocalAuth, which validates it, so even BYPASS cannot patch it here
  const lockoutKeys = input.map((i) => i.key).filter((key) => LOCAL_AUTH_LOCKOUT_KEYS.includes(key));
  if (lockoutKeys.length > 0) {
    throw FunctionalError('Local authentication lockout settings can only be edited through updateLocalAuth', { lockoutKeys });
  }

  const data = hasSetXTMHubCapability ? completeXTMHubDataForRegistration(user, input) : input;

  // The settings are read from the database: they know a license that the cache of this node does not yet
  const settings = await getSettings(context);
  let isLicenseActivated = false;
  const enterpriseLicense = data.find((inputData) => inputData.key === 'enterprise_license');
  // Enterprise Edition granted by the Filigran license of XTM One is not revocable here: XTM One owns it
  if (enterpriseLicense && !enterpriseLicense.value?.some((value) => isNotEmptyField(value))
    && getEnterpriseEditionInfo(settings).license_source === PlatformEeSource.XtmOneLicense) {
    throw UnsupportedError('The Enterprise Edition is granted by the Filigran license of XTM One and cannot be disabled in this platform');
  }
  if (enterpriseLicense && enterpriseLicense.value?.length > 0) {
    const license = enterpriseLicense.value[0];
    if (isNotEmptyField(license)) {
      const info = decodeLicensePem(settings, license);
      if (!info.license_validated) {
        throw UnsupportedError('Invalid license');
      }
      isLicenseActivated = true;
    }
  }
  // Removing the Filigran logos is an Enterprise Edition feature: turning it on needs the license (or one given by the same edit),
  // turning it off never does
  // Every edit of the key counts: with a repeated key the last one is the one that is written
  const whitemarks = data.filter((inputData) => inputData.key === 'platform_whitemark');
  if (whitemarks.some((whitemark) => whitemark.value?.some((value) => value === true || value === 'true'))
    && !isLicenseActivated && !isEnterpriseEditionFromSettings(settings)) {
    throw UnsupportedError('Enterprise edition is not enabled');
  }
  const cguStatus = data.find((inputData) => inputData.key === 'filigran_chatbot_ai_cgu_status');
  if (cguStatus && cguStatus.value) {
    const validStatuses = Object.values(CguStatus);
    if (!Array.isArray(cguStatus.value) || cguStatus.value.length > 1 || !validStatuses.includes(cguStatus.value[0])) {
      throw UnsupportedError(`Invalid CGU status, expected one of ${validStatuses.join(', ')}`);
    }
  }

  checkDateDisplayInput(data, 'platform_date_format', 'platform_time_format');

  data.filter((inputData) => inputData.key === LOGIN_HISTORY_SETTING).forEach((inputData) => checkLoginHistoryCountEdit(inputData.value));

  const ipWhitelist = data.find((inputData) => inputData.key === 'platform_ip_whitelist');
  if (ipWhitelist && Array.isArray(ipWhitelist.value) && ipWhitelist.value.length > 0) {
    const invalidEntries = ipWhitelist.value.filter((entry) => {
      if (typeof entry !== 'string' || entry.trim() === '') return true;
      try {
        if (entry.includes('/')) {
          ipaddr.parseCIDR(entry.trim());
        } else {
          ipaddr.parse(entry.trim());
        }
        return false;
      } catch {
        return true;
      }
    });
    if (invalidEntries.length > 0) {
      throw UnsupportedError(`Invalid IP address or CIDR entries in allow list: ${invalidEntries.join(', ')}`);
    }
  }

  // With app:admin:secure_by_default, a password policy that the configured admin password does not match would make the platform refuse to start
  const passwordPolicyEdits = data.filter((inputData) => inputData.key.startsWith('password_policy_'));
  if (passwordPolicyEdits.length > 0) {
    checkPolicyAcceptsAdminPassword(context, { ...settings, ...Object.fromEntries(passwordPolicyEdits.map((inputData) => [inputData.key, inputData.value?.[0]])) });
  }

  await updateAttribute(context, user, settingsId, ENTITY_TYPE_SETTINGS, data);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${data.map((i) => i.key).join(', ')}\` for \`platform settings\``,
    context_data: { id: settingsId, entity_type: ENTITY_TYPE_SETTINGS, input: data },
  });
  const updatedSettings = await getSettings(context);
  return notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, user);
};

export const setupEnterpriseLicense = (context, user, { settingId, license }) => {
  return settingsEditField(context, user, settingId, [{ key: 'enterprise_license', value: [license] }]);
};

export const getMessagesFilteredByRecipients = (user, settings) => {
  const messages = JSON.parse(settings.platform_messages ?? '[]');
  return messages.filter(({ recipients }) => {
    // eslint-disable-next-line max-len
    return isEmptyField(recipients) || recipients.some((recipientId) => [user.id, ...user.groups.map(({ id }) => id), ...user.organizations.map(({ id }) => id)].includes(recipientId));
  });
};

export const settingEditMessage = async (context, user, settingsId, message) => {
  const messageToStore = {
    ...message,
    updated_at: now(),
  };
  const settings = await getEntityFromCache(context, user, ENTITY_TYPE_SETTINGS);
  const messages = JSON.parse(settings.platform_messages ?? '[]');
  const existingIdx = messages.findIndex((m) => m.id === message.id);
  if (existingIdx > -1) {
    messages[existingIdx] = messageToStore;
  } else {
    messages.push({
      ...messageToStore,
      id: generateInternalId(),
    });
  }
  const patch = { platform_messages: JSON.stringify(messages) };
  const { element } = await patchAttribute(context, user, settingsId, ENTITY_TYPE_SETTINGS, patch);
  return notify(BUS_TOPICS[ENTITY_TYPE_SETTINGS].EDIT_TOPIC, element, user);
};

export const settingDeleteMessage = async (context, user, settingsId, messageId) => {
  const settings = await getEntityFromCache(context, user, ENTITY_TYPE_SETTINGS);
  const messages = JSON.parse(settings.platform_messages ?? '[]');
  const existingIdx = messages.findIndex((m) => m.id === messageId);
  if (existingIdx > -1) {
    messages.splice(existingIdx, 1);
  } else {
    throw UnsupportedError('This message does not exist', { messageId });
  }
  const patch = { platform_messages: JSON.stringify(messages) };
  const { element } = await patchAttribute(context, user, settingsId, ENTITY_TYPE_SETTINGS, patch);
  return notify(BUS_TOPICS[ENTITY_TYPE_SETTINGS].EDIT_TOPIC, element, user);
};

const MAP_CUSTOM_FILE_KEY = 'maps/world.pmtiles';

export const uploadMapCustomFile = async (context, user, file) => {
  const { createReadStream, filename } = await file;
  const stream = createReadStream();
  const contentDisposition = `attachment; filename="${filename}"`;
  await rawUploadWithMetadata(MAP_CUSTOM_FILE_KEY, stream, contentDisposition);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: 'uploads map custom file',
    context_data: { entity_type: ENTITY_TYPE_SETTINGS, input: { key: 'map_custom_file' } },
  });
  return getSettings(context);
};

export const deleteMapCustomFile = async (context, user) => {
  await deleteFileFromStorage(MAP_CUSTOM_FILE_KEY);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: 'deletes map custom file',
    context_data: { entity_type: ENTITY_TYPE_SETTINGS, input: { key: 'map_custom_file' } },
  });
  return getSettings(context);
};

export const getMapCustomFileInfo = async () => {
  return getFileMetadata(MAP_CUSTOM_FILE_KEY);
};

const COUNTRIES_CUSTOM_FILE_KEY = 'maps/countries.json.gz';
const gunzip = promisify(gunzipCallback);
const gzip = promisify(gzipCallback);

const isGzipped = (content) => content.length >= 2 && content[0] === 0x1f && content[1] === 0x8b;

export const decodeCountriesFile = async (content) => {
  let json = content;
  if (isGzipped(content)) {
    try {
      json = await gunzip(content);
    } catch {
      throw FunctionalError('Countries file is not a readable gzip archive');
    }
  }
  let collection;
  try {
    collection = JSON.parse(json.toString('utf8'));
  } catch {
    throw FunctionalError('Countries file is not valid JSON');
  }
  if (collection?.type !== 'FeatureCollection' || !Array.isArray(collection.features) || collection.features.length === 0) {
    throw FunctionalError('Countries file must be a GeoJSON FeatureCollection holding at least one feature');
  }
  if (collection.features.some((feature) => typeof feature?.properties?.ISO3 !== 'string' || isEmptyField(feature.properties.ISO3))) {
    throw FunctionalError('Every feature of the countries file must carry an ISO3 code as a string');
  }
  return json;
};

export const uploadCountriesCustomFile = async (context, user, file) => {
  const { createReadStream, filename } = await file;
  const content = await streamToBuffer(createReadStream());
  const json = await decodeCountriesFile(content);
  const contentDisposition = `attachment; filename="${filename.replace(/\.gz$/i, '')}"`;
  await rawUploadWithMetadata(COUNTRIES_CUSTOM_FILE_KEY, await gzip(json), contentDisposition, 'gzip');
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: 'uploads countries custom file',
    context_data: { entity_type: ENTITY_TYPE_SETTINGS, input: { key: 'countries_custom_file' } },
  });
  return getSettings(context);
};

export const deleteCountriesCustomFile = async (context, user) => {
  await deleteFileFromStorage(COUNTRIES_CUSTOM_FILE_KEY);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: 'deletes countries custom file',
    context_data: { entity_type: ENTITY_TYPE_SETTINGS, input: { key: 'countries_custom_file' } },
  });
  return getSettings(context);
};

export const getCountriesCustomFileInfo = async () => {
  return getFileMetadata(COUNTRIES_CUSTOM_FILE_KEY);
};

export const getCriticalAlerts = async (context, user) => {
  // only 1 critical alert is checked: null confidence level on groups
  // it's for admins only (only them can take action)
  if (isUserHasCapability(user, SETTINGS_SET_ACCESSES)) {
    const allGroups = await fullEntitiesOrRelationsList(context, user, [ENTITY_TYPE_GROUP], {});
    // if at least one have a null effective confidence level, it's an issue
    const groupsWithNull = allGroups.filter((group) => !group.group_confidence_level);
    if (groupsWithNull.length === 0) {
      return [];
    }
    return [{
      type: 'GROUP_WITH_NULL_CONFIDENCE_LEVEL',
      // default message for API users
      message: 'Some groups have field group_confidence_level to null, members will not be able to use the platform properly.',
      details: {
        groups: groupsWithNull,
      },
    }];
  }

  // no alert
  return [];
};

// The default theme of the platform, undefined when none is set or it no longer exists
export const getPlatformDefaultTheme = async (context, user) => {
  const settings = await getSettingsFromDatabase(context);
  return settings.platform_theme ? findThemeById(context, user, settings.platform_theme) : undefined;
};

// The only writer of platform_bootstrap_status
export const setPlatformBootstrapStatus = async (context, user, status) => {
  if (!PLATFORM_BOOTSTRAP_STATUSES.includes(status)) {
    throw UnsupportedError(`Invalid platform bootstrap status, expected one of ${PLATFORM_BOOTSTRAP_STATUSES.join(', ')}`);
  }
  const settings = await getSettings(context);
  const data = [{ key: PLATFORM_BOOTSTRAP_STATUS_KEY, value: [status] }];
  await updateAttribute(context, user, settings.id, ENTITY_TYPE_SETTINGS, data);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${PLATFORM_BOOTSTRAP_STATUS_KEY}\` for \`platform settings\``,
    context_data: { id: settings.id, entity_type: ENTITY_TYPE_SETTINGS, input: data },
  });
  const updatedSettings = await getSettings(context);
  return notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, user);
};
