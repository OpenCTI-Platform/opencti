import gql from 'graphql-tag';
import { afterAll, describe, expect, it } from 'vitest';
import conf from '../../../src/config/conf';
import { resetCacheForEntity } from '../../../src/database/cache';
import { ENTITY_TYPE_SETTINGS } from '../../../src/schema/internalObject';
import { isSessionPresenceManagerEnabled, isSessionPresenceSupported } from '../../../src/modules/session/session-presence-domain';
import { USER_EDITOR, USER_PLATFORM_ADMIN, USER_SECURITY } from '../../utils/testQuery';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';

const READ_QUERY = gql`
  query sessionPresenceSettings {
    sessionPresenceSettings {
      enabled
      manager_enabled
      supported
      grace_period
    }
  }
`;

const EDIT_QUERY = gql`
  mutation SessionPresenceSettingsEdit($input: SessionPresenceSettingsInput!) {
    sessionPresenceSettingsEdit(input: $input) {
      enabled
      manager_enabled
      supported
    }
  }
`;

const SETTINGS_ID_QUERY = gql`
  query settingsId {
    settings {
      id
    }
  }
`;

const SETTINGS_EDIT_QUERY = gql`
  mutation SettingsEdit($id: ID!, $input: [EditInput]!) {
    settingsEdit(id: $id) {
      fieldPatch(input: $input) {
        id
      }
    }
  }
`;

const readEnabled = async (): Promise<boolean> => {
  resetCacheForEntity(ENTITY_TYPE_SETTINGS);
  const { data } = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: {} });
  return data?.sessionPresenceSettings.enabled;
};
const editSettings = (input: Record<string, unknown>) => ({ query: EDIT_QUERY, variables: { input } });

// The feature flag is on for the integration tests (`enabled_dev_features: ["*"]`)
describe('Session presence settings resolver', () => {
  afterAll(async () => {
    // Back to the default of a platform never configured, for the next test files
    await queryAsAdminWithSuccess(editSettings({ enabled: false }));
  });

  it('should be disabled when not configured, with the status of the cluster and the grace period of the configuration', async () => {
    resetCacheForEntity(ENTITY_TYPE_SETTINGS);
    const { data } = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: {} });
    expect(data?.sessionPresenceSettings).toEqual({
      enabled: false,
      manager_enabled: await isSessionPresenceManagerEnabled(),
      supported: await isSessionPresenceSupported(),
      grace_period: conf.get('app:session_presence:grace_period'),
    });
  });

  it('should enable the logout when the last tab is closed', async () => {
    const { data } = await queryAsAdminWithSuccess(editSettings({ enabled: true }));
    expect(data?.sessionPresenceSettingsEdit.enabled).toBe(true);
    expect(await readEnabled()).toBe(true);
  });

  it('should keep the setting when it is left out or sent as null', async () => {
    const { data: leftOut } = await queryAsAdminWithSuccess(editSettings({}));
    expect(leftOut?.sessionPresenceSettingsEdit.enabled).toBe(true);
    const { data: sentAsNull } = await queryAsAdminWithSuccess(editSettings({ enabled: null }));
    expect(sentAsNull?.sessionPresenceSettingsEdit.enabled).toBe(true);
    expect(await readEnabled()).toBe(true);
  });

  // The setting is shown on the Authentications page, which needs SETTINGS_SETAUTH
  it('should allow reading and editing the setting with SETTINGS_SETAUTH capability only', async () => {
    const { data: read } = await queryAsUserWithSuccess(USER_SECURITY, { query: READ_QUERY, variables: {} });
    expect(read?.sessionPresenceSettings.enabled).toBe(true);
    const { data: edited } = await queryAsUserWithSuccess(USER_SECURITY, editSettings({ enabled: false }));
    expect(edited?.sessionPresenceSettingsEdit.enabled).toBe(false);
    expect(await readEnabled()).toBe(false);
  });

  it('should reject reading and editing the setting with SETTINGS_SETPARAMETERS capability only', async () => {
    await queryAsUserIsExpectedForbidden(USER_PLATFORM_ADMIN, { query: READ_QUERY, variables: {} });
    await queryAsUserIsExpectedForbidden(USER_PLATFORM_ADMIN, editSettings({ enabled: true }));
    expect(await readEnabled()).toBe(false);
  });

  it('should reject reading and editing the setting without settings capability', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: READ_QUERY, variables: {} });
    await queryAsUserIsExpectedForbidden(USER_EDITOR, editSettings({ enabled: true }));
    expect(await readEnabled()).toBe(false);
  });

  it('should reject the edition through the platform settings, even with BYPASS', async () => {
    const { data } = await queryAsAdminWithSuccess({ query: SETTINGS_ID_QUERY, variables: {} });
    await queryAsAdminWithError(
      { query: SETTINGS_EDIT_QUERY, variables: { id: data?.settings.id, input: { key: 'session_presence_settings', value: [{ enabled: true }] } } },
      'You cannot update incompatible attribute',
    );
    expect(await readEnabled()).toBe(false);
  });
});
