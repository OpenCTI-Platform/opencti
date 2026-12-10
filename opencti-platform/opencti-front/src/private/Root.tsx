import { StyledEngineProvider } from '@mui/material/styles';
import React, { FunctionComponent, useMemo } from 'react';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery, useSubscription } from 'react-relay';
import { Navigate, useLocation } from 'react-router';
import { AnalyticsProvider } from 'use-analytics';
import Analytics from 'analytics';
import { availableLanguage, ConnectedIntlProvider } from '../components/AppIntlProvider';
import { ConnectedThemeProvider } from '../components/AppThemeProvider';
import { SYSTEM_BANNER_HEIGHT } from '../public/components/SystemBanners';
import { FilterDefinition, PlatformLang, UserContext } from '../utils/hooks/useAuth';
import platformModuleHelper from '../utils/platformModulesHelper';
import { ONE_SECOND } from '../utils/Time';
import { isNotEmptyField } from '../utils/utils';
import Index from './Index';
import EERequestContext from './components/common/entreprise_edition/EERequestContext';
import { renderFeedbackRequest } from './components/common/entreprise_edition/EETooltip';
import useQueryLoading from '../utils/hooks/useQueryLoading';
import Loader from '../components/Loader';
import generateAnalyticsConfig from './Analytics';
import { RootMe_data$key } from './__generated__/RootMe_data.graphql';
import { RootPrivateQuery, RootPrivateQuery$data } from './__generated__/RootPrivateQuery.graphql';
import { RootSettings$data, RootSettings$key } from './__generated__/RootSettings.graphql';
import useNetworkCheck from '../utils/hooks/useCheckNetwork';
import { useBaseHrefAbsolute } from '../utils/hooks/useDocumentModifier';
import useActiveTheme from '../utils/hooks/useActiveTheme';
import { AppDataProvider } from '../utils/hooks/useAppData';
import { ExportThemeProvider } from '../utils/ExportThemeContext';
import defaultBrowserLang, { LANGUAGES } from '../utils/BrowserLanguage';
import { resolveDateDisplay } from '../utils/dateDisplay';
import { CustomViewsPreloadedDataContextProvider } from './components/custom_views/CustomViewsPreloadedDataContext';

const rootSettingsFragment = graphql`
  fragment RootSettings on Settings {
    id
    platform_title
    platform_demo
    platform_banner_text
    platform_no_access_message
    request_access_enabled
    platform_url
    platform_user_statuses {
      status
      message
    }
    platform_banner_level
    platform_critical_alerts {
      message
      type
      details {
        groups {
          id 
          name 
        }
      }
    }
    platform_language
    platform_date_format
    platform_time_format
    platform_openaev_url
    platform_opencrq_url
    platform_xtmhub_url
    xtm_hub_registration_status
    xtm_hub_backend_is_reachable
    platform_whitemark
    platform_organization {
      id
    }
    platform_session_idle_timeout
    platform_session_timeout
    platform_feature_flags {
      id
      enable
    }
    playground_enabled
    platform_modules {
      id
      enable
      running
      warning
    }
    filigran_chatbot_ai_cgu_status
    filigran_chatbot_ai_url
    platform_enterprise_edition {
      license_validated
      license_expired
      license_expiration_date
      license_start_date
      license_expiration_prevention
      license_valid_cert
      license_customer
      license_enterprise
      license_platform
      license_platform_match
      license_type
      license_extra_expiration
      license_extra_expiration_days
      license_source
    }
    platform_theme {
      name
      theme_logo
      theme_logo_login
      theme_logo_collapsed
      theme_text_color
      id
      built_in
      theme_nav
      theme_primary
      theme_secondary
      theme_text_color
      theme_accent
      theme_background
      theme_paper
    }
    ...AppThemeProvider_settings
    ...AppIntlProvider_settings
    ...PasswordPolicies
    ...Policies
    analytics_google_analytics_v4
    platform_ai_enabled
    platform_ai_type
    platform_ai_has_token
    platform_trash_enabled
    platform_bootstrap_status
    platform_bootstrap_wizard_enabled
    filigran_chatbot_ai_cgu_status
    is_authentication_by_env
    platform_protected_sensitive_config {
      enabled
      markings {
        enabled
        protected_ids
      }
      groups {
        enabled
        protected_ids
      }
      roles {
        enabled
        protected_ids
      }
      rules {
        enabled
        protected_ids
      }
      file_indexing {
        enabled
        protected_ids
      }
      platform_organization {
        enabled
        protected_ids
      }
      ce_ee_toggle {
        enabled
        protected_ids
      }
      connector_reset {
        enabled
        protected_ids
      }
    }
    xtm_hub_token
    xtm_hub_registration_status
    metrics_definition {
      entity_type
      metrics {
        attribute
        name
      }
    }
  }
`;

const meUserFragment = graphql`
  fragment RootMe_data on MeUser {
    id
    name
    entity_type
    lastname
    language
    theme
    user_email
    individual_id
    no_creators
    restrict_delete
    draftContext {
      id
      name
      draft_status
      processingCount
      currentUserAccessRight
      authorizedMembers {
        id
        name
        entity_type
        access_right
        member_id
        groups_restriction {
          id
          name
        }
      }
    }
    effective_confidence_level {
      max_confidence
      overrides {
        entity_type
        max_confidence
      }
    }
    capabilities {
      name
    }
    capabilitiesInDraft {
      name
    }
    unit_system
    date_format
    time_format
    bootstrap_wizard_skipped
    submenu_show_icons
    submenu_auto_collapse
    monochrome_labels
    default_dashboards {
      id
      name
    }
    default_dashboard {
      id
    }
    default_dashboard_preset
    default_time_field
    default_hidden_types
    effective_confidence_level {
      max_confidence
    }
    default_marking {
      entity_type
      values {
        id
        definition
      }
    }
    administrated_organizations {
      id
      name
      authorized_authorities
    }
    objectOrganization {
      edges {
        node {
          id
          name
        }
      }
    }
    allowed_marking {
      id
      entity_type
      standard_id
      definition_type
      definition
      x_opencti_color
      x_opencti_order
    }
    max_shareable_marking {
      id
      definition_type
      x_opencti_order
    }
    personal_notifiers {
      id
      name
    }
    can_manage_sensitive_config
    unsubscribed_news_feed_types
    password_valid_until
  }
`;

// /!\ Besides refreshing `me`, this subscription keeps the tab's GraphQL WebSocket open for its whole life
// (the client is lazy): the platform relies on it to log a session out when its last tab is closed.
// Removing it silently disables that feature (guarded by tests_e2e/settings/sessionPresence.spec.ts).
const subscription = graphql`
  subscription RootMeSubscription {
    me {
      ...RootMe_data
    }
  }
`;

const rootPrivateQuery = graphql`
  query RootPrivateQuery {
    me {
      ...RootMe_data
    }
    settings {
      ...RootSettings
    }
    about {
      version
    }
    entitySettings {
      edges {
        node {
          id
          ...EntitySettingsFragment_entitySetting
        }
      }
    }
    ...useCustomViews_data @alias(as: "customViews")
    schemaSCOs: subTypes(type: "Stix-Cyber-Observable") {
      edges {
        node {
          id
          label
        }
      }
    }
    schemaSDOs: subTypes(type: "Stix-Domain-Object") {
      edges {
        node {
          id
          label
        }
      }
    }
    schemaSMOs: subTypes(type: "Stix-Meta-Object") {
      edges {
        node {
          id
          label
        }
      }
    }
    schemaSCRs: subTypes(type: "stix-core-relationship") {
      edges {
        node {
          id
          label
        }
      }
    }
    schemaRelationsTypesMapping {
      key
      values
    }
    schemaRelationsRefTypesMapping {
      key
      values {
        name
        toTypes
      }
    }
    filterKeysSchema {
      entity_type
      filters_schema {
        filterKey
        filterDefinition {
          filterKey
          label
          type
          multiple
          subEntityTypes
          elementsForFilterValuesSearch
          subFilters {
            filterKey
            label
            type
            multiple
            subEntityTypes
            elementsForFilterValuesSearch
          }
        }
      }
    }
    themes(orderBy: created_at, orderMode: desc) {
      edges {
        node {
          id
          name
          theme_background
          theme_accent
          theme_paper
          theme_nav
          theme_primary
          theme_secondary
          theme_text_color
          theme_logo
          theme_logo_collapsed
          theme_logo_login
        }
      }
    }
  }
`;

const computeBannerSettings = (settings: RootSettings$data) => {
  const bannerLevel = settings.platform_banner_level;
  const bannerText = settings.platform_banner_text;
  const isBannerActivated = isNotEmptyField(bannerLevel) && isNotEmptyField(bannerText);
  const idleTimeout = settings.platform_session_idle_timeout ?? 0;
  const sessionTimeout = settings.platform_session_timeout ?? 0;
  const idleLimit = idleTimeout ? Math.floor(idleTimeout / ONE_SECOND) : 0;
  const sessionLimit = sessionTimeout
    ? Math.floor(sessionTimeout / ONE_SECOND)
    : 0;
  const bannerHeightNumber = isBannerActivated ? SYSTEM_BANNER_HEIGHT : 0;
  const bannerHeight = bannerHeightNumber !== 0 ? `${bannerHeightNumber}px` : '0';
  return {
    bannerText,
    bannerLevel,
    bannerHeight,
    bannerHeightNumber,
    idleLimit,
    sessionLimit,
  };
};

const FORCE_PASSWORD_CHANGE_PATH = '/dashboard/change-password';

const isPasswordExpiredFront = (user: { password_valid_until?: string | null }) => {
  if (!user.password_valid_until) {
    return false;
  }
  const expiryDate = new Date(user.password_valid_until);
  if (Number.isNaN(expiryDate.getTime())) {
    return false;
  }
  return new Date().getTime() >= expiryDate.getTime();
};

interface RootComponentProps {
  queryData: RootPrivateQuery$data;
}

const RootComponent: FunctionComponent<RootComponentProps> = ({ queryData }) => {
  const {
    me: meFragment,
    settings: settingsFragment,
    entitySettings,
    schemaSCOs,
    schemaSDOs,
    schemaSMOs,
    schemaSCRs,
    schemaRelationsTypesMapping,
    schemaRelationsRefTypesMapping,
    filterKeysSchema,
    about,
    themes,
  } = queryData;
  const settings = useFragment<RootSettings$key>(rootSettingsFragment, settingsFragment);
  const me = useFragment<RootMe_data$key>(meUserFragment, meFragment);
  const location = useLocation();

  const { activeTheme } = useActiveTheme({
    userThemeId: me?.theme,
    platformTheme: settings.platform_theme,
    allThemes: themes,
  });

  const subConfig = useMemo(
    () => ({
      subscription,
      variables: {},
    }),
    [me.id],
  );
  useSubscription(subConfig);

  const schema = useMemo(() => ({
    scos: schemaSCOs.edges.map((sco) => sco.node),
    sdos: schemaSDOs.edges.map((sco) => sco.node),
    smos: schemaSMOs.edges.map((smo) => smo.node),
    scrs: schemaSCRs.edges.map((scr) => scr.node),
    schemaRelationsTypesMapping: new Map(schemaRelationsTypesMapping.map((n) => [n.key, n.values])),
    schemaRelationsRefTypesMapping: new Map(schemaRelationsRefTypesMapping.map((n) => [n.key, n.values])),
    filterKeysSchema: new Map(filterKeysSchema.map((n) => {
      const filtersSchema = new Map(n.filters_schema.map((o) => [o.filterKey, o.filterDefinition as FilterDefinition]));
      return [n.entity_type, filtersSchema];
    })),
  }), [schemaSCOs, schemaSDOs, schemaSMOs, schemaSCRs, schemaRelationsTypesMapping,
    schemaRelationsRefTypesMapping, filterKeysSchema]);

  // TODO : Use the hook useHelper when all project is pure function //
  const bannerSettings = useMemo(() => computeBannerSettings(settings), [settings]);
  const platformModuleHelpers = useMemo(() => platformModuleHelper(settings), [settings]);
  const platformAnalyticsConfiguration = useMemo(() => generateAnalyticsConfig(settings), [settings]);
  const metricsDefinition = useMemo(() => Array.from(settings.metrics_definition || []), [settings.metrics_definition]);

  const xtmHubHealthUrl = isNotEmptyField(settings?.platform_xtmhub_url)
    ? `${settings.platform_xtmhub_url}/health`
    : null;
  const { isReachable } = useNetworkCheck(xtmHubHealthUrl);
  useBaseHrefAbsolute();

  const platformLanguage = settings.platform_language ?? null;
  const platformLang = platformLanguage !== null && platformLanguage !== 'auto' ? settings.platform_language : defaultBrowserLang;
  const lang: PlatformLang = me?.language && me.language !== 'auto' ? (me.language as PlatformLang) : (platformLang as PlatformLang);
  const supportedLocales: PlatformLang[] = availableLanguage.map(({ value }) => value);
  const selectedLocale = supportedLocales.includes(lang) ? lang : 'en-us';

  let unitSystem = me.unit_system || 'auto';
  if (unitSystem === 'auto' || unitSystem === '%future added value') {
    unitSystem = selectedLocale === LANGUAGES.ENGLISH ? 'Imperial' : 'Metric';
  }
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const dateDisplay = useMemo(
    () => resolveDateDisplay(me, settings),
    [me.date_format, me.time_format, settings.platform_date_format, settings.platform_time_format],
  );

  const contextValue = useMemo(() => ({
    queryData,
    me,
    settings,
    bannerSettings,
    entitySettings,
    platformModuleHelpers,
    schema,
    isXTMHubAccessible: isReachable,
    about,
    themes,
    unitSystem,
    dateDisplay,
    locale: selectedLocale,
    tz,
  }), [me, settings, bannerSettings, entitySettings, platformModuleHelpers,
    schema, isReachable, about, themes, unitSystem, dateDisplay, selectedLocale, tz]);

  const passwordExpired = isPasswordExpiredFront(me);
  const onForcePasswordChangeRoute = location.pathname.startsWith(FORCE_PASSWORD_CHANGE_PATH);

  if (passwordExpired && !onForcePasswordChangeRoute) {
    return <Navigate to={FORCE_PASSWORD_CHANGE_PATH} replace={true} />;
  }

  if (!passwordExpired && onForcePasswordChangeRoute) {
    return <Navigate to="/dashboard" replace={true} />;
  }

  return (
    <UserContext.Provider value={contextValue}>
      <ExportThemeProvider>
        <StyledEngineProvider injectFirst={true}>
          <ConnectedThemeProvider
            settings={settings}
            activeTheme={activeTheme}
          >
            <ConnectedIntlProvider settings={settings}>
              <AppDataProvider
                isPublicRoute={false}
                metricsDefinition={metricsDefinition}
              >
                <AnalyticsProvider instance={Analytics(platformAnalyticsConfiguration)}>
                  <EERequestContext.Provider value={renderFeedbackRequest}>
                    <Index settings={settings} />
                  </EERequestContext.Provider>
                </AnalyticsProvider>
              </AppDataProvider>
            </ConnectedIntlProvider>
          </ConnectedThemeProvider>
        </StyledEngineProvider>
      </ExportThemeProvider>
    </UserContext.Provider>
  );
};

interface PrivateRootPreloadedQueryDataProps {
  queryRef: PreloadedQuery<RootPrivateQuery>;
};

const PrivateRootPreloadedQueryData = ({ queryRef }: PrivateRootPreloadedQueryDataProps) => {
  const queryData = usePreloadedQuery(rootPrivateQuery, queryRef);
  return (
    <CustomViewsPreloadedDataContextProvider customViews={queryData.customViews}>
      <RootComponent queryData={queryData} />
    </CustomViewsPreloadedDataContextProvider>
  );
};

const Root = () => {
  const queryRef = useQueryLoading<RootPrivateQuery>(rootPrivateQuery, {});
  return (
    <>
      {queryRef && (
        <React.Suspense fallback={<Loader />}>
          <PrivateRootPreloadedQueryData queryRef={queryRef} />
        </React.Suspense>
      )}
    </>
  );
};

export default Root;
