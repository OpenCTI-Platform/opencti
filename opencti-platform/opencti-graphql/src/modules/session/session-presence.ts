import { registerSettingsAttribute } from '../settings/settings-attributes';
import { sessionPresenceSettingsAttribute } from './session-presence-attributes';

// The session presence settings are stored in the platform settings, read and edited through session-presence-domain
registerSettingsAttribute(sessionPresenceSettingsAttribute);
