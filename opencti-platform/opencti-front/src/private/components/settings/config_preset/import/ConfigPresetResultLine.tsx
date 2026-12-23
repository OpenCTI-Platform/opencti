import React, { FunctionComponent } from 'react';
import { CheckCircleOutlined } from '@mui/icons-material';
import { Chip, Text } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import { translateConfigPresetEntityTypes } from '../configPresetEntityTypes';

export type ConfigPresetResultStatus = 'CREATED' | 'OVERWRITTEN' | 'SKIPPED' | 'FAILED';

interface ConfigPresetResultLineProps {
  // Absent when the line is shown on the row of the item, which already has its label
  label?: string;
  status: ConfigPresetResultStatus | string;
  // The English sentence of the backend: translated when it is a known one, shown as is otherwise
  reason?: string | null;
  // The code of the importer behind the reason: what the line shows depends on it, not on the text
  code?: string | null;
  // The item went well: a tick leads the line
  isDone?: boolean;
  // The reason is shown elsewhere (under the label of the row, in the preview)
  withoutReason?: boolean;
}

const STATUS_LABELS: Record<ConfigPresetResultStatus, string> = {
  CREATED: 'Created',
  OVERWRITTEN: 'Overwritten',
  SKIPPED: 'Skipped',
  FAILED: 'Failed',
};

const STATUS_SEVERITIES = {
  CREATED: 'low',
  OVERWRITTEN: 'info',
  SKIPPED: 'neutral',
  FAILED: 'critical',
} as const;

// An item the platform has as it is: skipped, but said without the status, which would read as if something was ignored
export const CODE_UNCHANGED = 'unchanged';

type Translate = ReturnType<typeof useFormatter>['t_i18n'];

// The reasons are sentences of the backend (the API exposes them as text), so they are matched here to be translated
const translateKnownReason = (t_i18n: Translate, reason: string): string | undefined => {
  switch (reason) {
    case 'Already exists': return t_i18n('Already exists');
    case 'Already up to date': return t_i18n('Already up to date');
    case 'Nothing to import': return t_i18n('Nothing to import');
    case 'Unexpected item id': return t_i18n('Unexpected item id');
    case 'Unknown message': return t_i18n('Unknown message');
    case 'Several case templates have this name': return t_i18n('Several case templates have this name');
    case 'The standard id of the label does not match its value': return t_i18n('The standard id of the label does not match its value');
    case 'The standard id of the kill chain phase does not match its names': return t_i18n('The standard id of the kill chain phase does not match its names');
    case 'The standard id of the status template does not match its name': return t_i18n('The standard id of the status template does not match its name');
    case 'The id of the vocabulary category does not match its category': return t_i18n('The id of the vocabulary category does not match its category');
    case 'This vocabulary category is closed, new values cannot be added': return t_i18n('This vocabulary category is closed, new values cannot be added');
    case 'Vocabulary entries already exist': return t_i18n('Vocabulary entries already exist');
    case 'Unknown rule': return t_i18n('Unknown rule');
    case 'Activating the rule starts a scan of the knowledge base': return t_i18n('Activating the rule starts a scan of the knowledge base');
    case 'Deactivating the rule starts a scan that deletes what it inferred': return t_i18n('Deactivating the rule starts a scan that deletes what it inferred');
    case 'The rule engine is disabled': return t_i18n('The rule engine is disabled');
    case 'The standard id of the theme does not match its id': return t_i18n('The standard id of the theme does not match its id');
    case 'The standard id of the theme is required to overwrite it': return t_i18n('The standard id of the theme is required to overwrite it');
    case 'Built-in theme': return t_i18n('Built-in theme');
    case 'Theme already exists': return t_i18n('Theme already exists');
    case 'Theme name already exists': return t_i18n('Theme name already exists');
    case 'The standard id of the fintel design does not match its id': return t_i18n('The standard id of the fintel design does not match its id');
    case 'Fintel design already exists': return t_i18n('Fintel design already exists');
    case 'Fintel design name already exists': return t_i18n('Fintel design name already exists');
    case 'The logo of the fintel design is too large': return t_i18n('The logo of the fintel design is too large');
    case 'The logo of the fintel design is not a supported image': return t_i18n('The logo of the fintel design is not a supported image');
    case 'The standard id of the fintel template does not match its id': return t_i18n('The standard id of the fintel template does not match its id');
    case 'Fintel template already exists': return t_i18n('Fintel template already exists');
    case 'Fintel template name already exists': return t_i18n('Fintel template name already exists');
    case 'A template with the same name already exists in its entity type': return t_i18n('A template with the same name already exists in its entity type');
    case 'The entity type of the fintel template cannot change': return t_i18n('The entity type of the fintel template cannot change');
    case 'FINTEL templates are not available for this entity type': return t_i18n('FINTEL templates are not available for this entity type');
    case 'The filters of the widgets are malformed': return t_i18n('The filters of the widgets are malformed');
    case 'The standard id of the role does not match its name': return t_i18n('The standard id of the role does not match its name');
    case 'Role already exists': return t_i18n('Role already exists');
    case 'Role name already exists': return t_i18n('Role name already exists');
    case 'The Administrator role keeps the bypass capability': return t_i18n('The Administrator role keeps the bypass capability');
    case 'Grants sensitive rights': return t_i18n('Grants sensitive rights');
    case 'Removes sensitive rights': return t_i18n('Removes sensitive rights');
    case 'Marking already exists': return t_i18n('Marking already exists');
    case 'The standard id of the marking does not match its definition': return t_i18n('The standard id of the marking does not match its definition');
    case 'The order of the marking changes': return t_i18n('The order of the marking changes');
    case 'Groups that get new markings automatically get this one': return t_i18n('Groups that get new markings automatically get this one');
    case 'The expiration date of the users\' passwords changes': return t_i18n('The expiration date of the users\' passwords changes');
    case 'The users\' passwords no longer expire': return t_i18n('The users\' passwords no longer expire');
    case 'Users can view the users of other organizations': return t_i18n('Users can view the users of other organizations');
    case 'The standard id of the group does not match its name': return t_i18n('The standard id of the group does not match its name');
    case 'Group already exists': return t_i18n('Group already exists');
    case 'Group name already exists': return t_i18n('Group name already exists');
    case 'New users join this group automatically': return t_i18n('New users join this group automatically');
    case 'New integration users join this group automatically': return t_i18n('New integration users join this group automatically');
    case 'The main organization requires the Enterprise Edition': return t_i18n('The main organization requires the Enterprise Edition');
    case 'Requires the right to manage the sensitive configuration': return t_i18n('Requires the right to manage the sensitive configuration');
    case 'The Administrators group keeps the Administrator role': return t_i18n('The Administrators group keeps the Administrator role');
    case 'Requires Enterprise Edition': return t_i18n('Requires Enterprise Edition');
    case 'Several dissemination lists have this name': return t_i18n('Several dissemination lists have this name');
    case 'Another dissemination list of the bundle has this name': return t_i18n('Another dissemination list of the bundle has this name');
    case 'Dissemination list already exists': return t_i18n('Dissemination list already exists');
    case 'Dissemination list name already exists': return t_i18n('Dissemination list name already exists');
    case 'Several saved filters have this name': return t_i18n('Several saved filters have this name');
    case 'Another saved filter of the bundle has this name': return t_i18n('Another saved filter of the bundle has this name');
    case 'Saved filter already exists': return t_i18n('Saved filter already exists');
    case 'Saved filter name already exists': return t_i18n('Saved filter name already exists');
    case 'Dashboard variables cannot be used in a saved filter': return t_i18n('Dashboard variables cannot be used in a saved filter');
    case 'Imported inactive: enable it manually': return t_i18n('Imported inactive: enable it manually');
    case 'Overwritten and deactivated: enable it manually': return t_i18n('Overwritten and deactivated: enable it manually');
    case 'A built-in decay rule cannot be overwritten': return t_i18n('A built-in decay rule cannot be overwritten');
    case 'Several decay rules have this name': return t_i18n('Several decay rules have this name');
    case 'Another decay rule of the bundle has this name': return t_i18n('Another decay rule of the bundle has this name');
    case 'Decay rule already exists': return t_i18n('Decay rule already exists');
    case 'Decay rule name already exists': return t_i18n('Decay rule name already exists');
    case 'Several decay exclusion rules have this name': return t_i18n('Several decay exclusion rules have this name');
    case 'Another decay exclusion rule of the bundle has this name': return t_i18n('Another decay exclusion rule of the bundle has this name');
    case 'Decay exclusion rule already exists': return t_i18n('Decay exclusion rule already exists');
    case 'Decay exclusion rule name already exists': return t_i18n('Decay exclusion rule name already exists');
    case 'Several form intakes have this name': return t_i18n('Several form intakes have this name');
    case 'Another form intake of the bundle has this name': return t_i18n('Another form intake of the bundle has this name');
    case 'Form intake already exists': return t_i18n('Form intake already exists');
    case 'Groups, markings or labels not found are left out of the form': return t_i18n('Groups, markings or labels not found are left out of the form');
    case 'The password policy cannot be satisfied: its maximum length is below what its other rules require':
      return t_i18n('The password policy cannot be satisfied: its maximum length is below what its other rules require');
    case 'Connector already exists': return t_i18n('Connector already exists');
    case 'A connector that is not managed by the platform has this name': return t_i18n('A connector that is not managed by the platform has this name');
    case 'Connector name already exists': return t_i18n('Connector name already exists');
    case 'There is no connector manager configured': return t_i18n('There is no connector manager configured');
    case 'You have not defined a default group for ingestion users': return t_i18n('You have not defined a default group for ingestion users');
    case 'Service account not found': return t_i18n('Service account not found');
    case 'The confidence level of the service account is not changed': return t_i18n('The confidence level of the service account is not changed');
    case 'Playbook already exists': return t_i18n('Playbook already exists');
    case 'Playbook name already exists': return t_i18n('Playbook name already exists');
    case 'Several playbooks have this name: import it as a copy': return t_i18n('Several playbooks have this name: import it as a copy');
    case 'Running: the new definition applies at once': return t_i18n('Running: the new definition applies at once');
    case 'Feed already exists': return t_i18n('Feed already exists');
    case 'Feed name already exists': return t_i18n('Feed name already exists');
    case 'Several feeds have this name: import it as a copy': return t_i18n('Several feeds have this name: import it as a copy');
    case 'Authentication is managed by the environment variables of the platform': return t_i18n('Authentication is managed by the environment variables of the platform');
    case 'Refused: no login method would be left on the platform': return t_i18n('Refused: no login method would be left on the platform');
    case 'The provider points to another server: the stored credentials are not kept': return t_i18n('The provider points to another server: the stored credentials are not kept');
    case 'Imported disabled: enable it after a login test': return t_i18n('Imported disabled: enable it after a login test');
    case 'Overwritten and disabled: enable it after a login test': return t_i18n('Overwritten and disabled: enable it after a login test');
    case 'The authentication provider has no identifier': return t_i18n('The authentication provider has no identifier');
    case 'Authentication provider identifier already exists': return t_i18n('Authentication provider identifier already exists');
    case 'Another authentication provider of the bundle has this identifier': return t_i18n('Another authentication provider of the bundle has this identifier');
    case 'Authentication provider already exists': return t_i18n('Authentication provider already exists');
    case 'An authentication provider of another type has this identifier': return t_i18n('An authentication provider of another type has this identifier');
    case 'The id of the authentication provider does not match its identifier': return t_i18n('The id of the authentication provider does not match its identifier');
    case 'The local authentication stays enabled': return t_i18n('The local authentication stays enabled');
    case 'The client certificate authentication is imported disabled: enable it after a login test':
      return t_i18n('The client certificate authentication is imported disabled: enable it after a login test');
    case 'The headers authentication is imported disabled: enable it after a login test':
      return t_i18n('The headers authentication is imported disabled: enable it after a login test');
    case 'The client certificate and headers authentications require the Enterprise Edition':
      return t_i18n('The client certificate and headers authentications require the Enterprise Edition');
    default: break;
  }
  const missingUsers = reason.match(/^Users not found: (.+)$/)?.[1];
  if (missingUsers) {
    return t_i18n('Users not found: {users}', { values: { users: missingUsers } });
  }
  const missingGroups = reason.match(/^Groups not found: (.+)$/)?.[1];
  if (missingGroups) {
    return t_i18n('Groups not found: {groups}', { values: { groups: missingGroups } });
  }
  const missingOrganizations = reason.match(/^Organizations not found: (.+)$/)?.[1];
  if (missingOrganizations) {
    return t_i18n('Organizations not found: {organizations}', { values: { organizations: missingOrganizations } });
  }
  const callbackUrl = reason.match(/^Callback URL to check: (.+)$/)?.[1];
  if (callbackUrl) {
    return t_i18n('Callback URL to check: {url}', { values: { url: callbackUrl } });
  }
  const missingReferences = reason.match(/^References not found: (.+)$/)?.[1];
  if (missingReferences) {
    return t_i18n('References not found: {references}', { values: { references: missingReferences } });
  }
  const emptiedAccessRestrictions = reason.match(/^Access restrictions left empty: (.+)$/)?.[1];
  if (emptiedAccessRestrictions) {
    return t_i18n('Access restrictions left empty: {nodes}', { values: { nodes: emptiedAccessRestrictions } });
  }
  const runAsReset = reason.match(/^Run as reset to (.+)$/)?.[1];
  if (runAsReset) {
    return t_i18n('Run as reset to {name}', { values: { name: runAsReset } });
  }
  const mainOrganization = reason.match(/^Sets the main organization: (.+)$/)?.[1];
  if (mainOrganization) {
    return t_i18n('Sets the main organization: {name}', { values: { name: mainOrganization } });
  }
  const missingOrganization = reason.match(/^Main organization not found: (.+)$/)?.[1];
  if (missingOrganization) {
    return t_i18n('Main organization not found: {name}', { values: { name: missingOrganization } });
  }
  const missingRoles = reason.match(/^Roles could not be imported: (.+)$/)?.[1];
  if (missingRoles) {
    return t_i18n('Roles could not be imported: {roles}', { values: { roles: missingRoles } });
  }
  const missingMarkings = reason.match(/^Markings not found: (.+)$/)?.[1];
  if (missingMarkings) {
    return t_i18n('Markings not found: {markings}', { values: { markings: missingMarkings } });
  }
  const missingCredentials = reason.match(/^Configuration to provide: (.+)$/)?.[1];
  if (missingCredentials) {
    return t_i18n('Configuration to provide: {keys}', { values: { keys: missingCredentials } });
  }
  const emptyUriParameters = reason.match(/^URI parameters left empty: (.+)$/)?.[1];
  if (emptyUriParameters) {
    return t_i18n('URI parameters left empty: {parameters}', { values: { parameters: emptyUriParameters } });
  }
  const missingAuthor = reason.match(/^Author not found: (.+)$/)?.[1];
  if (missingAuthor) {
    return t_i18n('Author not found: {name}', { values: { name: missingAuthor } });
  }
  const missingDefaultValues = reason.match(/^Mapper default values not found: (.+)$/)?.[1];
  if (missingDefaultValues) {
    return t_i18n('Mapper default values not found: {attributes}', { values: { attributes: missingDefaultValues } });
  }
  const createdJsonMapper = reason.match(/^JSON mapper created: (.+)$/)?.[1];
  if (createdJsonMapper) {
    return t_i18n('JSON mapper created: {name}', { values: { name: createdJsonMapper } });
  }
  const recentVersion = reason.match(/^Exported from a more recent platform: (.+)$/)?.[1];
  if (recentVersion) {
    return t_i18n('Exported from a more recent platform: {version}', { values: { version: recentVersion } });
  }
  const unsupportedVersion = reason.match(/^Exported from a version that is no longer supported: (.+) \(minimum (.+)\)$/);
  if (unsupportedVersion) {
    return t_i18n('Exported from a version that is no longer supported: {version} (minimum {minimum})', { values: { version: unsupportedVersion[1], minimum: unsupportedVersion[2] } });
  }
  const unreadableVersion = reason.match(/^Unreadable version: (.+)$/)?.[1];
  if (unreadableVersion) {
    return t_i18n('Unreadable version: {version}', { values: { version: unreadableVersion } });
  }
  const unavailableConnector = reason.match(/^Connector not available on this platform: (.+)$/)?.[1];
  if (unavailableConnector) {
    return t_i18n('Connector not available on this platform: {image}', { values: { image: unavailableConnector } });
  }
  const removedRoles = reason.match(/^Roles removed: (.+)$/)?.[1];
  if (removedRoles) {
    return t_i18n('Roles removed: {roles}', { values: { roles: removedRoles } });
  }
  const removedMarkings = reason.match(/^Markings removed: (.+)$/)?.[1];
  if (removedMarkings) {
    return t_i18n('Markings removed: {markings}', { values: { markings: removedMarkings } });
  }
  const notAllowedShareable = reason.match(/^Shareable markings not allowed by the group: (.+)$/)?.[1];
  if (notAllowedShareable) {
    return t_i18n('Shareable markings not allowed by the group: {markings}', { values: { markings: notAllowedShareable } });
  }
  const missingDashboard = reason.match(/^Default dashboard not found: (.+)$/)?.[1];
  if (missingDashboard) {
    return t_i18n('Default dashboard not found: {name}', { values: { name: missingDashboard } });
  }
  const missingFilterValues = reason.match(/^Filter values not found, kept as they are: (.+)$/)?.[1];
  if (missingFilterValues) {
    return t_i18n('Filter values not found, kept as they are: {ids}', { values: { ids: missingFilterValues } });
  }
  const missingMembers = reason.match(/^Members not found, left out: (.+)$/)?.[1];
  if (missingMembers) {
    return t_i18n('Members not found, left out: {ids}', { values: { ids: missingMembers } });
  }
  const unknownCapabilities = reason.match(/^Unknown capabilities: (.+)$/)?.[1];
  if (unknownCapabilities) {
    return t_i18n('Unknown capabilities: {capabilities}', { values: { capabilities: unknownCapabilities } });
  }
  const draftCapabilities = reason.match(/^Capabilities not available in draft: (.+)$/)?.[1];
  if (draftCapabilities) {
    return t_i18n('Capabilities not available in draft: {capabilities}', { values: { capabilities: draftCapabilities } });
  }
  const removedCapabilities = reason.match(/^Capabilities removed: (.+)$/)?.[1];
  if (removedCapabilities) {
    return t_i18n('Capabilities removed: {capabilities}', { values: { capabilities: removedCapabilities } });
  }
  const removedDraftCapabilities = reason.match(/^Capabilities in draft removed: (.+)$/)?.[1];
  if (removedDraftCapabilities) {
    return t_i18n('Capabilities in draft removed: {capabilities}', { values: { capabilities: removedDraftCapabilities } });
  }
  const aliasOwner = reason.match(/^The name is an alias of the vocabulary entry (.+)$/)?.[1];
  if (aliasOwner) {
    return t_i18n('The name is an alias of the vocabulary entry {name}', { values: { name: aliasOwner } });
  }
  const takenAlias = reason.match(/^The alias (.+) belongs to another vocabulary entry$/)?.[1];
  if (takenAlias) {
    return t_i18n('The alias {alias} belongs to another vocabulary entry', { values: { alias: takenAlias } });
  }
  const copyName = reason.match(/^Added as "(.+)"$/)?.[1];
  if (copyName) {
    return t_i18n('Added as "{name}"', { values: { name: copyName } });
  }
  const hiddenTypes = reason.match(/^Entity types that cannot be hidden: (.+)$/)?.[1];
  if (hiddenTypes) {
    return t_i18n('Entity types that cannot be hidden: {types}', { values: { types: hiddenTypes } });
  }
  const shownTypes = reason.match(/^Entity types shown again: (.+)$/)?.[1];
  if (shownTypes) {
    return t_i18n('Entity types shown again: {types}', { values: { types: translateConfigPresetEntityTypes(t_i18n, shownTypes) } });
  }
  const defaultThemeName = reason.match(/^Default theme (.+) could not be imported$/)?.[1];
  if (defaultThemeName) {
    return t_i18n('Default theme {name} could not be imported', { values: { name: defaultThemeName } });
  }
  return undefined;
};

// A vocabulary category that fails says which entry failed: `<entry>: <reason>`. An entry name can hold ': ' itself, so the reason is the
// part after the first ': ' that is a reason the front knows. What is not known is shown as is.
const translateReason = (t_i18n: Translate, reason: string) => {
  const known = translateKnownReason(t_i18n, reason);
  if (known !== undefined) {
    return known;
  }
  for (let separator = reason.indexOf(': '); separator >= 0; separator = reason.indexOf(': ', separator + 1)) {
    const translated = translateKnownReason(t_i18n, reason.slice(separator + 2));
    if (translated !== undefined) {
      return `${reason.slice(0, separator)}: ${translated}`;
    }
  }
  return reason;
};

export const translateReasons = (t_i18n: Translate, reason: string) => reason.split('\n').map((part) => translateReason(t_i18n, part)).join(' · ');

// The result of an item of an import: its status and the reason
const ConfigPresetResultLine: FunctionComponent<ConfigPresetResultLineProps> = ({ label, status, reason, code, isDone = false, withoutReason = false }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const known = status in STATUS_LABELS;
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1), flexWrap: 'wrap' }}>
      {isDone && <CheckCircleOutlined aria-hidden data-testid="config-preset-result-tick" fontSize="small" style={{ color: theme.palette.success.main }} />}
      {label && <Text variant="content-base">{label}</Text>}
      {code !== CODE_UNCHANGED && (
        <Chip
          label={known ? t_i18n(STATUS_LABELS[status as ConfigPresetResultStatus]) : status}
          severity={known ? STATUS_SEVERITIES[status as ConfigPresetResultStatus] : 'neutral'}
        />
      )}
      {reason && !withoutReason && <Text variant="content-compact" style={{ color: theme.palette.text.secondary }}>{translateReasons(t_i18n, reason)}</Text>}
    </div>
  );
};

export default ConfigPresetResultLine;
