import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { registerModules } from '../../../src/composition-root';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import type { Change } from '../../../src/types/event';
import {
  generateCreateMessage,
  generateDeleteMessage,
  generateMergeMessage,
  generateMessageFromChanges,
  generateRestoreMessage,
  humanizeRawValue,
  toHistoryPlainText,
  truncateHistoryValue,
} from '../../../src/database/data-changes';
import {
  type AttributeDefinition,
  authorizedMembers,
  authorizedMembersActivationDate,
  confidence,
  coverageInformation,
  creators,
  customFieldValues,
  files,
  lang,
  revoked,
  xOpenctiAliases,
} from '../../../src/schema/attribute-definition';
import { DefaultFormating } from '../../../src/utils/humanize';
import { height, type Measurement, weight } from '../../../src/modules/threatActorIndividual/threatActorIndividual';
import { workflowId } from '../../../src/modules/attributes/stixDomainObject-registrationAttributes';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import type { EntityFileReference } from '../../../src/modules/internal/document/document-types';
import { RELATION_HAS_COVERED, RELATION_USES } from '../../../src/schema/stixCoreRelationship';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';

registerModules();

describe('generateUpdatePatchMessage tests', () => {
  // generate
  it('should generate message for simple field update', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [
          { raw: 'updated' },
        ],
        changes_removed: [
          { raw: 'initial' },
        ],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `updated` in `Description`');
  });
  it('should generate message for file update with markings', () => {
    const addFile: EntityFileReference = {
      id: 'import/Report/abc123/secret-doc.pdf',
      name: 'secret-doc.pdf',
      mime_type: 'application/pdf',
      version: '2025-11-12T15:28:21.073Z',
      file_markings: ['bff2afb7-03d3-40ad-bdd0-d6977f045ddg'],
    };
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_CONTAINER_REPORT + '--' + files.name,
        changes_removed: [],
        changes_added: [{ raw: JSON.stringify(addFile) }],
      },
    ];
    const resolvedMap = { 'bff2afb7-03d3-40ad-bdd0-d6977f045ddg': 'TLP:GREEN' };
    const message = generateMessageFromChanges(resolvedMap, changes);
    expect(message).toEqual('adds `secret-doc.pdf (TLP:GREEN)` in `Files`');
  });
  it('should generate message for custom field values as a replace of each field with its label', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_CONTAINER_REPORT + '--' + customFieldValues.name,
        changes_removed: [{ raw: JSON.stringify({ field_id: 'cf-id-1', field_name: 'x_opencti_cf_note', string_value: 'before' }) }],
        changes_added: [{ raw: JSON.stringify({ field_id: 'cf-id-1', field_name: 'x_opencti_cf_note', string_value: 'after' }) }],
      },
    ];
    const message = generateMessageFromChanges({ 'cf-id-1': 'Analyst note' }, changes);
    expect(message).toEqual('replaces `after` in `Analyst note`');
  });
  it('should generate message for custom field values with nothing for a removed value and the technical name if not resolved', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_CONTAINER_REPORT + '--' + customFieldValues.name,
        changes_removed: [{ raw: JSON.stringify({ field_id: 'cf-id-1', field_name: 'x_opencti_cf_note', string_value: 'before' }) }],
        changes_added: [{ raw: JSON.stringify({ field_id: 'cf-id-2', field_name: 'x_opencti_cf_tags', select_values: ['a', 'b'] }) }],
      },
    ];
    const message = generateMessageFromChanges({ 'cf-id-1': 'Analyst note' }, changes);
    expect(message).toEqual('replaces `a, b` in `x_opencti_cf_tags` - `nothing` in `Analyst note`');
  });
  it('should generate message for custom field date values formatted as standard dates', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_CONTAINER_REPORT + '--' + customFieldValues.name,
        changes_removed: [],
        changes_added: [{ raw: JSON.stringify({ field_id: 'cf-id-1', field_name: 'x_opencti_cf_due', date_value: '2026-10-12T15:26:00.081Z' }) }],
      },
    ];
    const message = generateMessageFromChanges({ 'cf-id-1': 'Due date' }, changes, { ...DefaultFormating, tz: 'Europe/Paris' });
    expect(message).toEqual('replaces `October 12 2026, 5:26:00 PM` in `Due date`');
  });
  it('should humanize custom field values with the label of the field', () => {
    const value = { raw: JSON.stringify({ field_id: 'cf-id-1', field_name: 'x_opencti_cf_due', date_value: '2026-10-12T15:26:00.081Z' }) };
    expect(humanizeRawValue({ 'cf-id-1': 'Due date' }, customFieldValues as AttributeDefinition, value, DefaultFormating))
      .toEqual('Due date: October 12 2026, 3:26:00 PM');
    expect(humanizeRawValue({}, customFieldValues as AttributeDefinition, value, DefaultFormating))
      .toEqual('x_opencti_cf_due: October 12 2026, 3:26:00 PM');
  });
  it('should generate message for coverage score update with each coverage name and score', () => {
    const changes: Change[] = [
      {
        field: RELATION_HAS_COVERED + '--' + coverageInformation.name,
        changes_added: [{ raw: JSON.stringify({ coverage_name: 'Detection', coverage_score: 80 }) }],
        changes_removed: [{ raw: JSON.stringify({ coverage_name: 'Detection', coverage_score: 50 }) }],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('adds `Detection: 80%` in `Coverage` | removes `Detection: 50%` in `Coverage`');
  });
  it('should humanize coverage information with a dash for a missing name or score', () => {
    const withoutScore = { raw: JSON.stringify({ coverage_name: 'Detection' }) };
    expect(humanizeRawValue({}, coverageInformation as AttributeDefinition, withoutScore, DefaultFormating)).toEqual('Detection: -');
    const withoutName = { raw: JSON.stringify({ coverage_score: 0 }) };
    expect(humanizeRawValue({}, coverageInformation as AttributeDefinition, withoutName, DefaultFormating)).toEqual('-: 0%');
  });
  it('should generate message fail for unexisting attribute', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--alias',
        changes_added: [{ raw: 'alias1' }],
        changes_removed: [{ raw: 'alias2' }],
      },
    ];
    const gen = () => generateMessageFromChanges({}, changes);
    expect(gen).toThrow();
  });
  it('should generate message for multi values field update', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_IDENTITY_ORGANIZATION + '--' + xOpenctiAliases.name,
        changes_added: [{ raw: 'alias1' }],
        changes_removed: [{ raw: 'alias2' }],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('adds `alias1` in `X_Aliases` | removes `alias2` in `X_Aliases`');
  });
  it('should generate message for simple field update if no previous value', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [
          { raw: 'initial' },
        ],
        changes_removed: [],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `initial` in `Description`');
  });
  it('should generate message for simple field update if no value', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [
          { raw: '' },
        ],
        changes_removed: [
          { raw: 'initial' },
        ],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `nothing` in `Description`');
  });
  it('should generate message for simple field update with multiple values', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [
          { raw: 'updated1' }, { raw: 'updated2' }, { raw: 'updated3' }, { raw: 'updated4' },
        ],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `updated1`, `updated2`, `updated3`, ... in `Description`');
  });
  it('should generate message for field update with multiple operations', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [{ raw: 'updated description' }],
        changes_removed: [{ raw: 'initial description' }],
      },
      {
        field: ENTITY_TYPE_MALWARE + '--name',
        changes_added: [{ raw: 'updated name' }],
        changes_removed: [{ raw: 'initial name' }],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `updated description` in `Description` - `updated name` in `Name`');
  });
  it('should generate message for Workflow status update', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_CONTAINER_REPORT + '--x_opencti_workflow_id',
        changes_removed: [{ raw: 'bff2afb7-03d3-40ad-bdd0-d6977f045ddg' }],
        changes_added: [{ raw: 'bff2afb7-03d3-40ad-bdd0-d6977f045ddf' }],
      },
    ];
    const resolvedMap = {
      'bff2afb7-03d3-40ad-bdd0-d6977f045ddg': 'NEW',
      'bff2afb7-03d3-40ad-bdd0-d6977f045ddf': 'ANALYZED',
    };
    const message = generateMessageFromChanges(resolvedMap, changes);
    expect(message).toEqual('replaces `ANALYZED` in `Workflow status`');
  });
  // humanize
  it('should humanize authorizedMembers correctly handled', () => {
    let human = humanizeRawValue({}, authorizedMembers as AttributeDefinition, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Restricted');
    human = humanizeRawValue(
      { '88ec0c6a-13ce-5e39-b486-354fe4a7084f': 'Julien' },
      authorizedMembers as AttributeDefinition,
      { raw: '{"id":"88ec0c6a-13ce-5e39-b486-354fe4a7084f","access_right":"admin"}' },
      DefaultFormating,
    );
    expect(human).toEqual('Julien (admin)');
    human = humanizeRawValue(
      { 'c0171b19-4ec4-492f-ba44-b223642523ca': 'Filigran', '5f6d506d-dd03-438e-b137-245933538f02': 'Administrator' },
      authorizedMembers as AttributeDefinition,
      { raw: '{"id":"c0171b19-4ec4-492f-ba44-b223642523ca","access_right":"view","groups_restriction_ids":["5f6d506d-dd03-438e-b137-245933538f02"]}' },
      DefaultFormating,
    );
    expect(human).toEqual('Filigran x [Administrator] (view)');
  });
  it('should humanize weight and height correctly handled', () => {
    // Height
    let human = humanizeRawValue({}, height as AttributeDefinition, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Restricted');
    let measure: Measurement = { measure: 10, date_seen: '' };
    human = humanizeRawValue({}, height as AttributeDefinition, { raw: JSON.stringify(measure) }, DefaultFormating);
    expect(human).toEqual('10.00 (m) at Invalid date');
    measure = { measure: 20, date_seen: '2026-01-28T12:27:18Z' };
    human = humanizeRawValue({}, height as AttributeDefinition, { raw: JSON.stringify(measure) }, DefaultFormating);
    expect(human).toEqual('20.00 (m) at January 28 2026, 12:27:18 PM');
    // Weight
    human = humanizeRawValue({}, weight as AttributeDefinition, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Restricted');
    measure = { measure: 10, date_seen: '' };
    human = humanizeRawValue({}, weight as AttributeDefinition, { raw: JSON.stringify(measure) }, DefaultFormating);
    expect(human).toEqual('10.00 (kg) at Invalid date');
    measure = { measure: 20, date_seen: '2026-01-28T12:27:18Z' };
    human = humanizeRawValue({}, weight as AttributeDefinition, { raw: JSON.stringify(measure) }, DefaultFormating);
    expect(human).toEqual('20.00 (kg) at January 28 2026, 12:27:18 PM');
  });
  it('should humanize creators correctly handled', () => {
    let human = humanizeRawValue({}, creators as AttributeDefinition, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Restricted');
    human = humanizeRawValue({
      '5f6d506d-dd03-438e-b137-245933538f02': 'Admin',
    }, creators as AttributeDefinition, { raw: '5f6d506d-dd03-438e-b137-245933538f02' }, DefaultFormating);
    expect(human).toEqual('Admin');
  });
  it('should humanize workflow correctly handled', () => {
    let human = humanizeRawValue({}, workflowId as AttributeDefinition, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Untranslated');
    human = humanizeRawValue({
      '5f6d506d-dd03-438e-b137-245933538f02': 'NEW',
    }, workflowId as AttributeDefinition, { raw: '5f6d506d-dd03-438e-b137-245933538f02' }, DefaultFormating);
    expect(human).toEqual('NEW');
  });
  it('should humanize standard attribute handled', () => {
    // Fake
    const fakeAttribute = { name: 'test', type: 'fake' } as unknown as AttributeDefinition;
    let human = humanizeRawValue({}, fakeAttribute, { raw: 'true' }, DefaultFormating);
    expect(human).toEqual('Untranslated');
    // Boolean
    human = humanizeRawValue({}, revoked, { raw: 'true' }, DefaultFormating);
    expect(human).toEqual('Yes');
    human = humanizeRawValue({}, revoked, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('No');
    // Date
    human = humanizeRawValue({}, authorizedMembersActivationDate, { raw: '-' }, DefaultFormating);
    expect(human).toEqual('Invalid date');
    human = humanizeRawValue({}, authorizedMembersActivationDate, { raw: '2026-01-28T12:27:18Z' }, DefaultFormating);
    expect(human).toEqual('January 28 2026, 12:27:18 PM');
    human = humanizeRawValue({}, authorizedMembersActivationDate, { raw: '1970-01-01T00:00:00.000Z' }, DefaultFormating);
    expect(human).toEqual('');
    human = humanizeRawValue({}, authorizedMembersActivationDate, { raw: '2026-01-28T12:27:18Z' }, { ...DefaultFormating, date_format: 'dmy_slash', time_format: 'minutes' });
    expect(human).toEqual('28/01/2026 12:27');
  });
  it('should humanize numeric attribute correctly', () => {
    const human = humanizeRawValue({}, confidence as AttributeDefinition, { raw: '75' }, DefaultFormating);
    expect(human).toEqual('75');
  });
  it('should humanize string vocab/enum attribute correctly', () => {
    const human = humanizeRawValue({}, lang as AttributeDefinition, { raw: 'en' }, DefaultFormating);
    expect(human).toEqual('en');
  });
});

describe('generateCreateMessage tests', () => {
  it('should generate create message for a STIX entity', () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE, name: 'Test Malware' };
    expect(generateCreateMessage(instance)).toEqual('creates a Malware `Test Malware`');
  });
  it('should generate create message for a basic relationship', () => {
    const instance = {
      entity_type: RELATION_USES,
      from: { entity_type: ENTITY_TYPE_MALWARE, name: 'Source Malware' },
      to: { entity_type: ENTITY_TYPE_CONTAINER_REPORT, name: 'Target Report' },
    };
    expect(generateCreateMessage(instance)).toEqual(
      'creates the relation uses from `Source Malware` (Malware) to `Target Report` (Report)',
    );
  });
  it('should generate create message for a PIR relation', () => {
    const instance = {
      entity_type: RELATION_IN_PIR,
      from: { entity_type: ENTITY_TYPE_MALWARE, name: 'Source Malware' },
      to: { entity_type: ENTITY_TYPE_CONTAINER_REPORT, name: 'Target Report' },
    };
    expect(generateCreateMessage(instance)).toEqual(
      'Malware `Source Malware` added to Report `Target Report`',
    );
  });
  it('should return dash for an unknown entity type', () => {
    const instance = { entity_type: 'UnregisteredCustomEntityType', name: 'Unknown' };
    expect(generateCreateMessage(instance)).toEqual('-');
  });
});

describe('generateDeleteMessage tests', () => {
  it('should generate delete message for a STIX entity', () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE, name: 'Test Malware' };
    expect(generateDeleteMessage(instance)).toEqual('deletes a Malware `Test Malware`');
  });
  it('should generate delete message for a PIR relation', () => {
    const instance = {
      entity_type: RELATION_IN_PIR,
      from: { entity_type: ENTITY_TYPE_MALWARE, name: 'Source Malware' },
      to: { entity_type: ENTITY_TYPE_CONTAINER_REPORT, name: 'Target Report' },
    };
    expect(generateDeleteMessage(instance)).toEqual(
      'Malware `Source Malware` removed from Report `Target Report`',
    );
  });
});

describe('generateRestoreMessage tests', () => {
  it('should generate restore message for a STIX entity', () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE, name: 'Test Malware' };
    expect(generateRestoreMessage(instance)).toEqual('restores a Malware `Test Malware`');
  });
});

describe('generateMergeMessage tests', () => {
  it('should generate merge message with multiple sources', () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE, name: 'Merged Malware' };
    const sources = [
      { entity_type: ENTITY_TYPE_MALWARE, name: 'Source1' },
      { entity_type: ENTITY_TYPE_MALWARE, name: 'Source2' },
    ];
    expect(generateMergeMessage(instance, sources)).toEqual(
      'merges Malware `Source1, Source2` in `Merged Malware`',
    );
  });
});

describe('generateMessageFromChanges edge cases', () => {
  it('should accumulate adds when multiple changes target the same multiple field', () => {
    // Covers line 186: actions['adds'].push(...) when the key already exists
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_IDENTITY_ORGANIZATION + '--' + xOpenctiAliases.name,
        changes_added: [{ raw: 'alias1' }],
        changes_removed: [],
      },
      {
        field: ENTITY_TYPE_IDENTITY_ORGANIZATION + '--' + xOpenctiAliases.name,
        changes_added: [{ raw: 'alias2' }],
        changes_removed: [],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('adds `alias1` in `X_Aliases` - `alias2` in `X_Aliases`');
  });
  it('should generate message with only removes for a multiple field', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_IDENTITY_ORGANIZATION + '--' + xOpenctiAliases.name,
        changes_added: [],
        changes_removed: [{ raw: 'alias1' }],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('removes `alias1` in `X_Aliases`');
  });
  it('should append "and N more operations" when changes exceed max', () => {
    const changes: Change[] = [
      { field: ENTITY_TYPE_MALWARE + '--description', changes_added: [{ raw: 'desc' }], changes_removed: [{ raw: 'old' }] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'new name' }], changes_removed: [{ raw: 'old name' }] },
      { field: ENTITY_TYPE_CONTAINER_REPORT + '--name', changes_added: [{ raw: 'report' }], changes_removed: [] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'extra' }], changes_removed: [] }, // 4th, only counted
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toContain(' and 1 more operation');
    expect(message).not.toContain('operations');
  });
  it('should pluralize the remaining operations', () => {
    const changes: Change[] = [
      { field: ENTITY_TYPE_MALWARE + '--description', changes_added: [{ raw: 'desc' }], changes_removed: [] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'a' }], changes_removed: [] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'b' }], changes_removed: [] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'c' }], changes_removed: [] },
      { field: ENTITY_TYPE_MALWARE + '--name', changes_added: [{ raw: 'd' }], changes_removed: [] },
    ];
    expect(generateMessageFromChanges({}, changes)).toMatch(/ and 2 more operations$/);
  });
});

describe('generateMessageFromChanges plain text values', () => {
  it('should strip html and line breaks from a rich text value and cut it on a word', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [{ raw: '<h1>CERT-FR Advisory</h1>\n<p>Subject: Multiple vulnerabilities in a well known product</p>' }],
        changes_removed: [],
      },
    ];
    const message = generateMessageFromChanges({}, changes);
    expect(message).toEqual('replaces `CERT-FR Advisory Subject: Multiple vulnerabilities…` in `Description`');
    expect(message).not.toMatch(/[<>\n]/);
  });
  it('should collapse a multi-line markdown value on one line', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [{ raw: '# Title\n\n- **first** point\n- [a link](https://example.com)' }],
        changes_removed: [],
      },
    ];
    expect(generateMessageFromChanges({}, changes)).toEqual('replaces `Title first point a link` in `Description`');
  });
  it('should neutralize backticks that would break the code span', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [{ raw: 'run `whoami` then ```ls```' }],
        changes_removed: [],
      },
    ];
    expect(generateMessageFromChanges({}, changes)).toEqual('replaces `run \'whoami\' then \'ls\'` in `Description`');
  });
  it('should write nothing for a value made only of markup', () => {
    const changes: Change[] = [
      {
        field: ENTITY_TYPE_MALWARE + '--description',
        changes_added: [{ raw: '<p>\n</p>' }],
        changes_removed: [],
      },
    ];
    expect(generateMessageFromChanges({}, changes)).toEqual('replaces `nothing` in `Description`');
  });
  it('should keep short and plain values untouched', () => {
    expect(toHistoryPlainText('APT 28 > APT 29')).toEqual('APT 28 > APT 29');
    expect(toHistoryPlainText('a &amp; b')).toEqual('a & b');
    expect(truncateHistoryValue('short')).toEqual('short');
    expect(toHistoryPlainText('__init__ module')).toEqual('__init__ module');
  });
  it('should cut on the last word boundary before the limit', () => {
    const value = 'An advisory about several vulnerabilities affecting products';
    expect(truncateHistoryValue(value)).toEqual('An advisory about several vulnerabilities…');
  });
  it('should cut a value without spaces at the limit', () => {
    const value = 'x'.repeat(80);
    expect(truncateHistoryValue(value)).toEqual(`${'x'.repeat(50)}…`);
  });
});
