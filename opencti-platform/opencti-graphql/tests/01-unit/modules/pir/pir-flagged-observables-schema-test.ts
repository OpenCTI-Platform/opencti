import { readFileSync } from 'node:fs';
import { Kind, parse, type ObjectTypeDefinitionNode } from 'graphql';
import { describe, expect, it } from 'vitest';

const { definitions } = parse(readFileSync('config/schema/opencti.graphql', 'utf8'));

/** The object types declared in the schema. */
const objectTypes = definitions.filter((definition): definition is ObjectTypeDefinitionNode => definition.kind === Kind.OBJECT_TYPE_DEFINITION);

/** Names of the arguments of a query. */
const queryArguments = (name: string) => objectTypes
  .find((type) => type.name.value === 'Query')?.fields
  ?.find((field) => field.name.value === name)?.arguments
  ?.map((argument) => argument.name.value) ?? [];

describe('PIR flagged observables in the GraphQL schema', () => {
  it('gives every observable type its PIR information', () => {
    const observableTypes = objectTypes.filter((type) => type.interfaces?.some((node) => node.name.value === 'StixCyberObservable'));
    const missing = observableTypes
      .filter((type) => !type.fields?.some((field) => field.name.value === 'pirInformation'))
      .map((type) => type.name.value);

    expect(observableTypes.length).toBeGreaterThan(0);
    expect(missing).toEqual([]);
  });

  it('lists the core objects of a PIR, sorted by score or by freshness', () => {
    const ordering = definitions.find((definition) => definition.kind === Kind.ENUM_TYPE_DEFINITION && definition.name.value === 'StixCoreObjectsOrdering');
    const values = ordering?.kind === Kind.ENUM_TYPE_DEFINITION ? ordering.values?.map((value) => value.name.value) : [];

    expect(queryArguments('stixCoreObjects')).toContain('pirId');
    expect(values).toEqual(expect.arrayContaining(['pir_score', 'last_pir_score_date', 'refreshed_at']));
  });
});
