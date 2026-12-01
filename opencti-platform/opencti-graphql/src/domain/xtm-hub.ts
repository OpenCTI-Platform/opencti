import { getEntitiesListFromCache, getEntityFromCache } from '../database/cache';
import type { BasicStoreSettings } from '../types/settings';
import type { AuthContext, AuthUser } from '../types/user';
import { ENTITY_TYPE_SETTINGS, ENTITY_TYPE_USER } from '../schema/internalObject';
import { type HubPlatformContract, type XtmHubCredentials, xtmHubClient } from '../modules/xtm/hub/xtm-hub-client';
import { type AutoRegisterInput, XtmHubRegistrationStatus } from '../generated/graphql';
import { updateAttribute } from '../database/middleware';
import { booleanConf, BUS_TOPICS, logApp, PLATFORM_VERSION } from '../config/conf';
import { HUB_REGISTRATION_MANAGER_USER } from '../utils/access';
import { getSettings, settingsEditField } from './settings';
import { notify } from '../database/redis';
import { utcDate } from '../utils/format';
import { sendAdministratorsLostConnectivityEmail } from '../modules/xtm/hub/xtm-hub-email';
import { getEnterpriseEditionInfo } from '../modules/settings/licensing';
import { deleteNewsFeedItemsByExternalId, upsertNewsFeed } from '../modules/xtm/hub/news-feed/news-feed-domain';
import { pushAll } from '../utils/arrayUtil';
import { promiseMap } from '../utils/promiseUtils';

interface AttributeUpdate {
  key: keyof BasicStoreSettings;
  value: unknown[];
}

// How this platform authenticates to XTM Hub, or nothing when it is not registered.
// Once XTM Hub has enrolled the platform key, every call is signed with it: an enrolled platform never falls back
// to the token, even when one is still stored.
export const getXtmHubCredentials = (
  settings: Pick<BasicStoreSettings, 'xtm_hub_token' | 'xtm_hub_key_enrolled_at'>,
): XtmHubCredentials | undefined => {
  if (settings.xtm_hub_key_enrolled_at) {
    return { kind: 'key' };
  }
  if (settings.xtm_hub_token) {
    return { kind: 'token', token: settings.xtm_hub_token };
  }
  return undefined;
};

export const checkXTMHubConnectivity = async (context: AuthContext, user: AuthUser): Promise<{
  status: XtmHubRegistrationStatus;
}> => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);
  await checkHubIfBackendIsReachable(context, user, settings);
  const credentials = getXtmHubCredentials(settings);
  if (!credentials) {
    return { status: XtmHubRegistrationStatus.Unregistered };
  }
  const platformContract: HubPlatformContract = getEnterpriseEditionInfo(settings).license_validated ? 'EE' : 'CE';
  const platformInformation = { platformId: settings.id, credentials, platformVersion: PLATFORM_VERSION, platformContract };
  const { status, commercialModel, organizationName } = await xtmHubClient.refreshRegistrationStatus(platformInformation);
  if (status === 'not_found') {
    logApp.warn('[XTMH] Platform was not found on XTM Hub');
    await resetRegistration(context, user, settings);
    return { status: XtmHubRegistrationStatus.Unregistered };
  }

  const isConnectivityActive = status === 'active';
  const newRegistrationStatus: XtmHubRegistrationStatus = isConnectivityActive ? XtmHubRegistrationStatus.Registered : XtmHubRegistrationStatus.LostConnectivity;
  const attributeUpdates: AttributeUpdate[] = [];

  const shouldUpdateRegistrationStatus = newRegistrationStatus !== settings.xtm_hub_registration_status;
  if (shouldUpdateRegistrationStatus) {
    attributeUpdates.push({ key: 'xtm_hub_registration_status', value: [newRegistrationStatus] });
  }

  const emailAttributeUpdates = await handleLostConnectivityEmail(context, settings, isConnectivityActive);
  pushAll(attributeUpdates, emailAttributeUpdates);

  if (isConnectivityActive) {
    attributeUpdates.push({ key: 'xtm_hub_last_connectivity_check', value: [new Date()] });
  }

  // An unreachable hub or an error returns no commercial model: keep the last known one.
  if (commercialModel && commercialModel !== settings.xtm_hub_commercial_model) {
    attributeUpdates.push({ key: 'xtm_hub_commercial_model', value: [commercialModel] });
  }

  // Same for the organization name: an older hub, an unreachable hub or an error keeps the last known one.
  if (organizationName && organizationName !== settings.xtm_hub_organization_name) {
    attributeUpdates.push({ key: 'xtm_hub_organization_name', value: [organizationName] });
  }

  if (attributeUpdates.length === 0) {
    return { status: newRegistrationStatus };
  }
  await updateAttribute(
    context,
    user,
    settings.id,
    ENTITY_TYPE_SETTINGS,
    attributeUpdates,
  );

  const updatedSettings = await getSettings(context);
  await notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, HUB_REGISTRATION_MANAGER_USER);

  return { status: newRegistrationStatus };
};

export const autoRegisterOpenCTI = async (context: AuthContext, user: AuthUser, input: AutoRegisterInput): Promise<{ success: boolean }> => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);

  const licenseInfo = getEnterpriseEditionInfo(settings);

  // A new registration: only the token it was given authenticates it.
  const credentials = getXtmHubCredentials({ xtm_hub_token: input.platform_token });
  if (!credentials) {
    return { success: false };
  }

  const users = await getEntitiesListFromCache(context, user, ENTITY_TYPE_USER) as AuthUser[];
  const existing_users_count = users.filter((user) => !user.user_service_account).length;

  const response = await xtmHubClient.autoRegister(
    {
      platformId: settings.id,
      credentials,
      platformUrl: settings.platform_url,
      platformTitle: settings.platform_title ?? '',
    },
    licenseInfo.license_type,
    existing_users_count,
  );
  if (!response.success) {
    return { success: false };
  }
  await settingsEditField(
    context,
    HUB_REGISTRATION_MANAGER_USER,
    settings.id,
    [
      { key: 'xtm_hub_token', value: [input.platform_token] },
      { key: 'xtm_hub_registration_status', value: ['registered'] },
    ],
  );
  return { success: true };
};

const resetRegistration = async (context: AuthContext, user: AuthUser, settings: BasicStoreSettings) => {
  const attributeUpdates: AttributeUpdate[] = [
    {
      key: 'xtm_hub_token',
      value: [],
    },
    {
      key: 'xtm_hub_registration_status',
      value: [XtmHubRegistrationStatus.Unregistered],
    },
    {
      key: 'xtm_hub_registration_user_id',
      value: [],
    },
    {
      key: 'xtm_hub_registration_user_name',
      value: [],
    },
    {
      key: 'xtm_hub_registration_date',
      value: [],
    },
    {
      key: 'xtm_hub_last_connectivity_check',
      value: [],
    },
    {
      key: 'xtm_hub_commercial_model',
      value: [],
    },
    {
      key: 'xtm_hub_organization_name',
      value: [],
    },
    // The key XTM Hub enrolled belonged to the registration it no longer knows.
    {
      key: 'xtm_hub_key_enrolled_at',
      value: [],
    },
  ];

  await updateAttribute(
    context,
    user,
    settings.id,
    ENTITY_TYPE_SETTINGS,
    attributeUpdates,
  );

  const updatedSettings = await getSettings(context);
  await notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, HUB_REGISTRATION_MANAGER_USER);
};

const checkHubIfBackendIsReachable = async (context: AuthContext, user: AuthUser, settings: BasicStoreSettings) => {
  const { isReachable } = await xtmHubClient.isBackendReachable();

  await updateAttribute(
    context,
    user,
    settings.id,
    ENTITY_TYPE_SETTINGS,
    [{ key: 'xtm_hub_backend_is_reachable', value: [isReachable] }],
  );

  if (!isReachable) {
    logApp.warn('[XTMH] Backend is unreachable');
  }

  const updatedSettings = await getSettings(context);
  await notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, HUB_REGISTRATION_MANAGER_USER);
};

const handleLostConnectivityEmail = async (context: AuthContext, settings: BasicStoreSettings, isConnectivityActive: boolean): Promise<AttributeUpdate[]> => {
  const lastCheckDate = utcDate(settings.xtm_hub_last_connectivity_check);
  const are24HoursPassed = utcDate().diff(lastCheckDate, 'hours') >= 24;
  const isEmailEnabled = booleanConf('xtm:xtmhub_connectivity_email_enabled', true);
  const shouldSendLostConnectivityEmail = !isConnectivityActive
    && are24HoursPassed
    && settings.xtm_hub_should_send_connectivity_email
    && isEmailEnabled;
  const attributeUpdates: AttributeUpdate[] = [];
  if (shouldSendLostConnectivityEmail) {
    try {
      await sendAdministratorsLostConnectivityEmail(context, settings);
      attributeUpdates.push({ key: 'xtm_hub_should_send_connectivity_email', value: [false] });
    } catch (error) {
      // A mail failure (a wrong SMTP configuration, for example) must not abort the connectivity check.
      // The flag stays true, so the next connectivity check sends the email again.
      logApp.warn('[XTMH] The lost connectivity email cannot be sent', { cause: error });
    }
  }

  const shouldAllowConnectivityLostEmailAgain = isConnectivityActive && !settings.xtm_hub_should_send_connectivity_email;
  if (shouldAllowConnectivityLostEmailAgain) {
    attributeUpdates.push({ key: 'xtm_hub_should_send_connectivity_email', value: [true] });
  }

  return attributeUpdates;
};

export const loadAndSaveLatestNewsFeed = async (context: AuthContext, user: AuthUser): Promise<void> => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);
  const credentials = getXtmHubCredentials(settings);
  if (!credentials) {
    logApp.info('[XTMH] Cannot fetch news feed: platform is not registered');
    return;
  }

  const {
    news_feed_items: newsFeedItems,
    available_news_feed_types: availableNewsFeedTypes,
  } = await xtmHubClient.consumeProvisionedNewsFeedItems(settings.id, credentials);

  if (availableNewsFeedTypes !== null) {
    await updateAttribute(
      context,
      user,
      settings.id,
      ENTITY_TYPE_SETTINGS,
      [{ key: 'xtm_hub_available_news_feed_types', value: availableNewsFeedTypes }],
    );

    const updatedSettings = await getSettings(context);
    await notify(BUS_TOPICS.Settings.EDIT_TOPIC, updatedSettings, HUB_REGISTRATION_MANAGER_USER);
  }

  if (newsFeedItems.length === 0) {
    return;
  }

  const users = await getEntitiesListFromCache(context, user, ENTITY_TYPE_USER) as AuthUser[];
  const nonServiceAccountUsers = users.filter((u) => !u.user_service_account);
  await promiseMap(newsFeedItems, async (feedItem) => {
    if (feedItem.is_deleted) {
      try {
        await deleteNewsFeedItemsByExternalId(context, user, feedItem.id);
      } catch (e) {
        logApp.error(e, { message: '[XTMH] Error deleting news feed item', feedItemId: feedItem.id });
      }
      return;
    }

    const subscribedUsers = nonServiceAccountUsers.filter((platformUser) => {
      const unsubscribedTypes = platformUser.unsubscribed_news_feed_types ?? [];
      const isUnsubscribed = unsubscribedTypes.includes('*') || unsubscribedTypes.includes(feedItem.type);
      return !isUnsubscribed;
    });

    await promiseMap(subscribedUsers, async (platformUser) => {
      try {
        await upsertNewsFeed(context, platformUser, {
          news_feed_item_id: feedItem.id,
          title: feedItem.title,
          news_feed_type: feedItem.type,
          tags: feedItem.tags,
          metadata: feedItem.metadata,
          creation_date: feedItem.creation_date,
          user_id: platformUser.id,
        });
      } catch (e) {
        logApp.error(e, { message: '[XTMH] Error upserting news feed item', userId: platformUser.id, feedItemId: feedItem.id });
      }
    }, 5);
  }, 5);
};

export const contactUsXtmHub = async (context: AuthContext, user: AuthUser, message: string): Promise<{ success: boolean }> => {
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);

  const credentials = getXtmHubCredentials(settings);
  if (!credentials) {
    logApp.warn('[XTMH] Cannot contact XTM Hub: platform is not registered');
    return { success: false };
  }

  const platformInformation = {
    platformId: settings.id,
    credentials,
  };

  return xtmHubClient.contactUs(platformInformation, message);
};
