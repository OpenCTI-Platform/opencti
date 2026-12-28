import React from 'react';
import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../../utils/tests/test-render';
import ConfigPresetResultLine from './ConfigPresetResultLine';

describe('ConfigPresetResultLine', () => {
  it.each([['CREATED', 'Created'], ['OVERWRITTEN', 'Overwritten'], ['SKIPPED', 'Skipped'], ['FAILED', 'Failed']])('renders the status %s', (status, text) => {
    testRender(<ConfigPresetResultLine label="Banner" status={status} />);
    expect(screen.getByText('Banner')).toBeInTheDocument();
    expect(screen.getByText(text)).toBeInTheDocument();
  });

  it('shows a reason that is not known as the backend returns it', () => {
    testRender(<ConfigPresetResultLine label="Theme" status="FAILED" reason="name: Too small" />);
    expect(screen.getByText('name: Too small')).toBeInTheDocument();
  });

  it('leaves the reason to the row that shows it under its label', () => {
    testRender(<ConfigPresetResultLine status="FAILED" reason="Theme already exists" withoutReason />);
    expect(screen.getByText('Failed')).toBeInTheDocument();
    expect(screen.queryByText('Theme already exists')).not.toBeInTheDocument();
  });

  it.each([
    ['Already exists', 'Already exists'],
    ['Nothing to import', 'Nothing to import'],
    ['Unexpected item id', 'Unexpected item id'],
    ['Unknown message', 'Unknown message'],
    ['Unknown rule', 'Unknown rule'],
    ['Activating the rule starts a scan of the knowledge base', 'Activating the rule starts a scan of the knowledge base'],
    ['Deactivating the rule starts a scan that deletes what it inferred', 'Deactivating the rule starts a scan that deletes what it inferred'],
    ['The rule engine is disabled', 'The rule engine is disabled'],
    ['The standard id of the theme does not match its id', 'The standard id of the theme does not match its id'],
    ['The standard id of the theme is required to overwrite it', 'The standard id of the theme is required to overwrite it'],
    ['Requires Enterprise Edition', 'Requires Enterprise Edition'],
    ['Built-in theme', 'Built-in theme'],
    ['Theme already exists', 'Theme already exists'],
    ['Theme name already exists', 'Theme name already exists'],
    ['The standard id of the fintel design does not match its id', 'The standard id of the fintel design does not match its id'],
    ['Fintel design already exists', 'Fintel design already exists'],
    ['Fintel design name already exists', 'Fintel design name already exists'],
    ['The logo of the fintel design is too large', 'The logo of the fintel design is too large'],
    ['The logo of the fintel design is not a supported image', 'The logo of the fintel design is not a supported image'],
    ['The standard id of the fintel template does not match its id', 'The standard id of the fintel template does not match its id'],
    ['Fintel template already exists', 'Fintel template already exists'],
    ['Fintel template name already exists', 'Fintel template name already exists'],
    ['A template with the same name already exists in its entity type', 'A template with the same name already exists in its entity type'],
    ['The entity type of the fintel template cannot change', 'The entity type of the fintel template cannot change'],
    ['FINTEL templates are not available for this entity type', 'FINTEL templates are not available for this entity type'],
    ['The filters of the widgets are malformed', 'The filters of the widgets are malformed'],
    ['Added as "Dark (1)"', 'Added as "Dark (1)"'],
    ['Default theme Dark could not be imported', 'Default theme Dark could not be imported'],
    ['Entity types that cannot be hidden: Foo, Bar', 'Entity types that cannot be hidden: Foo, Bar'],
    ['Entity types shown again: Channel, Report', 'Entity types shown again: Channel, Report'],
    ['The standard id of the role does not match its name', 'The standard id of the role does not match its name'],
    ['Role already exists', 'Role already exists'],
    ['Role name already exists', 'Role name already exists'],
    ['The Administrator role keeps the bypass capability', 'The Administrator role keeps the bypass capability'],
    ['Grants sensitive rights', 'Grants sensitive rights'],
    ['Unknown capabilities: FOO, BAR', 'Unknown capabilities: FOO, BAR'],
    ['Capabilities not available in draft: SETTINGS_SETACCESSES', 'Capabilities not available in draft: SETTINGS_SETACCESSES'],
    ['The standard id of the group does not match its name', 'The standard id of the group does not match its name'],
    ['Group already exists', 'Group already exists'],
    ['Group name already exists', 'Group name already exists'],
    ['New users join this group automatically', 'New users join this group automatically'],
    ['New integration users join this group automatically', 'New integration users join this group automatically'],
    ['Roles could not be imported: Analyst', 'Roles could not be imported: Analyst'],
    ['Markings not found: TLP:AMBER, PAP:RED', 'Markings not found: TLP:AMBER, PAP:RED'],
    ['Default dashboard not found: SOC overview', 'Default dashboard not found: SOC overview'],
    ['Roles removed: Hunter', 'Roles removed: Hunter'],
    ['Markings removed: PAP:RED', 'Markings removed: PAP:RED'],
    ['Capabilities removed: EXPLORE', 'Capabilities removed: EXPLORE'],
    ['Capabilities in draft removed: KNOWLEDGE_KNUPDATE', 'Capabilities in draft removed: KNOWLEDGE_KNUPDATE'],
    ['The main organization requires the Enterprise Edition', 'The main organization requires the Enterprise Edition'],
    ['Main organization not found: Filigran', 'Main organization not found: Filigran'],
    ['Requires the right to manage the sensitive configuration', 'Requires the right to manage the sensitive configuration'],
    ['The Administrators group keeps the Administrator role', 'The Administrators group keeps the Administrator role'],
    ['Removes sensitive rights', 'Removes sensitive rights'],
    ['Shareable markings not allowed by the group: TLP:RED', 'Shareable markings not allowed by the group: TLP:RED'],
    ['The order of the marking changes', 'The order of the marking changes'],
    ['Groups that get new markings automatically get this one', 'Groups that get new markings automatically get this one'],
    ['Sets the main organization: Filigran', 'Sets the main organization: Filigran'],
    ["The expiration date of the users' passwords changes", "The expiration date of the users' passwords changes"],
    ["The users' passwords no longer expire", "The users' passwords no longer expire"],
    ['Users can view the users of other organizations', 'Users can view the users of other organizations'],
    ['Several case templates have this name', 'Several case templates have this name'],
    ['Several dissemination lists have this name', 'Several dissemination lists have this name'],
    ['Another dissemination list of the bundle has this name', 'Another dissemination list of the bundle has this name'],
    ['Dissemination list already exists', 'Dissemination list already exists'],
    ['Dissemination list name already exists', 'Dissemination list name already exists'],
    ['Imported inactive: enable it manually', 'Imported inactive: enable it manually'],
    ['Overwritten and deactivated: enable it manually', 'Overwritten and deactivated: enable it manually'],
    ['A built-in decay rule cannot be overwritten', 'A built-in decay rule cannot be overwritten'],
    ['Several decay rules have this name', 'Several decay rules have this name'],
    ['Another decay rule of the bundle has this name', 'Another decay rule of the bundle has this name'],
    ['Decay rule already exists', 'Decay rule already exists'],
    ['Decay rule name already exists', 'Decay rule name already exists'],
    ['Several decay exclusion rules have this name', 'Several decay exclusion rules have this name'],
    ['Another decay exclusion rule of the bundle has this name', 'Another decay exclusion rule of the bundle has this name'],
    ['Decay exclusion rule already exists', 'Decay exclusion rule already exists'],
    ['Decay exclusion rule name already exists', 'Decay exclusion rule name already exists'],
    ['Several form intakes have this name', 'Several form intakes have this name'],
    ['Another form intake of the bundle has this name', 'Another form intake of the bundle has this name'],
    ['Form intake already exists', 'Form intake already exists'],
    ['Groups, markings or labels not found are left out of the form', 'Groups, markings or labels not found are left out of the form'],
    ['The standard id of the label does not match its value', 'The standard id of the label does not match its value'],
    ['The standard id of the kill chain phase does not match its names', 'The standard id of the kill chain phase does not match its names'],
    ['The standard id of the status template does not match its name', 'The standard id of the status template does not match its name'],
    ['The id of the vocabulary category does not match its category', 'The id of the vocabulary category does not match its category'],
    ['This vocabulary category is closed, new values cannot be added', 'This vocabulary category is closed, new values cannot be added'],
    ['Vocabulary entries already exist', 'Vocabulary entries already exist'],
    ['The name is an alias of the vocabulary entry fimi-report', 'The name is an alias of the vocabulary entry fimi-report'],
    ['The alias taken belongs to another vocabulary entry', 'The alias taken belongs to another vocabulary entry'],
    ['Connector already exists', 'Connector already exists'],
    ['A connector that is not managed by the platform has this name', 'A connector that is not managed by the platform has this name'],
    ['Connector name already exists', 'Connector name already exists'],
    ['There is no connector manager configured', 'There is no connector manager configured'],
    ['You have not defined a default group for ingestion users', 'You have not defined a default group for ingestion users'],
    ['Service account not found', 'Service account not found'],
    ['The confidence level of the service account is not changed', 'The confidence level of the service account is not changed'],
    ['Configuration to provide: MITRE_API_KEY', 'Configuration to provide: MITRE_API_KEY'],
    ['Connector not available on this platform: opencti/connector-mitre', 'Connector not available on this platform: opencti/connector-mitre'],
    ['Playbook already exists', 'Playbook already exists'],
    ['Playbook name already exists', 'Playbook name already exists'],
    ['Several playbooks have this name: import it as a copy', 'Several playbooks have this name: import it as a copy'],
    ['Running: the new definition applies at once', 'Running: the new definition applies at once'],
    ['Users not found: Jane', 'Users not found: Jane'],
    ['References not found: TLP:RED, ACME', 'References not found: TLP:RED, ACME'],
    ['Feed already exists', 'Feed already exists'],
    ['Feed name already exists', 'Feed name already exists'],
    ['Several feeds have this name: import it as a copy', 'Several feeds have this name: import it as a copy'],
    ['Author not found: Filigran', 'Author not found: Filigran'],
    ['URI parameters left empty: token, next_token', 'URI parameters left empty: token, next_token'],
    ['JSON mapper created: Vendor mapper', 'JSON mapper created: Vendor mapper'],
    ['Mapper default values not found: createdBy', 'Mapper default values not found: createdBy'],
    ['Playbook already exists', 'Playbook already exists'],
    ['Playbook name already exists', 'Playbook name already exists'],
    ['Several playbooks have this name: import it as a copy', 'Several playbooks have this name: import it as a copy'],
    ['Running: the new definition applies at once', 'Running: the new definition applies at once'],
    ['Users not found: Jane', 'Users not found: Jane'],
    ['References not found: TLP:RED, ACME', 'References not found: TLP:RED, ACME'],
    ['Access restrictions left empty: Restrict to analysts', 'Access restrictions left empty: Restrict to analysts'],
    ['Run as reset to admin', 'Run as reset to admin'],
    ['Exported from a more recent platform: 999.0.0', 'Exported from a more recent platform: 999.0.0'],
    ['Exported from a version that is no longer supported: 6.0.0 (minimum 7.261021.0)', 'Exported from a version that is no longer supported: 6.0.0 (minimum 7.261021.0)'],
    ['Unreadable version: not-a-version', 'Unreadable version: not-a-version'],
    ['Authentication is managed by the environment variables of the platform', 'Authentication is managed by the environment variables of the platform'],
    ['Refused: no login method would be left on the platform', 'Refused: no login method would be left on the platform'],
    ['The provider points to another server: the stored credentials are not kept', 'The provider points to another server: the stored credentials are not kept'],
    ['Imported disabled: enable it after a login test', 'Imported disabled: enable it after a login test'],
    ['Overwritten and disabled: enable it after a login test', 'Overwritten and disabled: enable it after a login test'],
    ['The authentication provider has no identifier', 'The authentication provider has no identifier'],
    ['Authentication provider identifier already exists', 'Authentication provider identifier already exists'],
    ['Another authentication provider of the bundle has this identifier', 'Another authentication provider of the bundle has this identifier'],
    ['Authentication provider already exists', 'Authentication provider already exists'],
    ['An authentication provider of another type has this identifier', 'An authentication provider of another type has this identifier'],
    ['The id of the authentication provider does not match its identifier', 'The id of the authentication provider does not match its identifier'],
    ['The local authentication stays enabled', 'The local authentication stays enabled'],
    ['The client certificate authentication is imported disabled: enable it after a login test', 'The client certificate authentication is imported disabled: enable it after a login test'],
    ['The headers authentication is imported disabled: enable it after a login test', 'The headers authentication is imported disabled: enable it after a login test'],
    ['The client certificate and headers authentications require the Enterprise Edition', 'The client certificate and headers authentications require the Enterprise Edition'],
    ['Groups not found: Analysts, SOC', 'Groups not found: Analysts, SOC'],
    ['Organizations not found: Filigran', 'Organizations not found: Filigran'],
    ['Callback URL to check: https://opencti.example.com/auth/oidc/callback', 'Callback URL to check: https://opencti.example.com/auth/oidc/callback'],
  ])('translates the reason %s', (reason, text) => {
    testRender(<ConfigPresetResultLine label="Theme" status="SKIPPED" reason={reason} />);
    expect(screen.getByText(text)).toBeInTheDocument();
  });

  it('translates each reason of an item that has several, and shows them on one line', () => {
    testRender(<ConfigPresetResultLine label="Group" status="CREATED" reason={'Added as "SOC (1)"\nMarkings not found: PAP:RED'} />);
    expect(screen.getByText('Added as "SOC (1)" · Markings not found: PAP:RED')).toBeInTheDocument();
  });

  it('translates the reason of each entry of a vocabulary category that fails, whatever the entry is named', () => {
    const reason = [
      'my-own-opinion: This vocabulary category is closed, new values cannot be added',
      'a: b: The alias taken belongs to another vocabulary entry',
      'weird, name: Something the front does not know',
    ].join('\n');
    testRender(<ConfigPresetResultLine label="Opinions" status="FAILED" reason={reason} />);
    expect(screen.getByText('my-own-opinion: This vocabulary category is closed, new values cannot be added'
      + ' · a: b: The alias taken belongs to another vocabulary entry'
      + ' · weird, name: Something the front does not know')).toBeInTheDocument();
  });

  it('says an item the platform has already as it is, without a status that would read as if it was ignored', () => {
    testRender(<ConfigPresetResultLine label="Banner" status="SKIPPED" reason="Already up to date" code="unchanged" />);
    expect(screen.getByText('Banner')).toBeInTheDocument();
    expect(screen.getByText('Already up to date')).toBeInTheDocument();
    expect(screen.queryByText('Skipped')).not.toBeInTheDocument();
  });

  it('keeps the status of a skipped item that is not unchanged, whatever its reason says', () => {
    testRender(<ConfigPresetResultLine label="Banner" status="SKIPPED" reason="Already up to date" code="not_overwrite" />);
    expect(screen.getByText('Skipped')).toBeInTheDocument();
  });

  it('shows an unknown status as is, and no reason when there is none', () => {
    testRender(<ConfigPresetResultLine label="Item" status="SOMETHING" reason={null} />);
    expect(screen.getByText('SOMETHING')).toBeInTheDocument();
  });
});
