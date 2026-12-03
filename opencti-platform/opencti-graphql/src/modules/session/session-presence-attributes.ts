import { SESSION_PRESENCE_FEATURE_FLAG } from '../../config/conf';
import type { AttributeDefinition } from '../../schema/attribute-definition';

// Stored in the platform settings, registered on them by the module (see session-presence).
// An object, to hold the next settings of the feature without another attribute of the settings
export const sessionPresenceSettingsAttribute: AttributeDefinition = {
  name: 'session_presence_settings',
  label: 'Session presence settings',
  type: 'object',
  format: 'standard',
  mandatoryType: 'no',
  editDefault: false,
  multiple: false,
  upsert: false,
  isFilterable: false,
  featureFlag: SESSION_PRESENCE_FEATURE_FLAG,
  mappings: [
    { name: 'enabled', label: 'Logout when the last tab is closed', type: 'boolean', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false },
  ],
};
