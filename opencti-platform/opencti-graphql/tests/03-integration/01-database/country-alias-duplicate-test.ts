import { afterAll, describe, expect, it } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, deleteElementById, updateAttribute } from '../../../src/database/middleware';
import { elFindByIds } from '../../../src/database/engine';
import { internalLoadById } from '../../../src/database/middleware-loader';
import { generateAliasesId, generateStandardId } from '../../../src/schema/identifier';
import { ENTITY_TYPE_LOCATION_COUNTRY } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntity } from '../../../src/types/store';

// A Country named with a country code must resolve to the Country holding this code as an alias,
// whatever the way the alias was added (#20225).

const createdIds = new Set<string>();

/**
 * Build a unique set of names for one scenario, so scenarios never collide with each other or with existing data.
 * @returns The main name, the long name and the country code of a test country.
 */
const buildCountryNames = () => {
  const suffix = uuidv4().slice(0, 8);
  return {
    mainName: `Testland ${suffix}`,
    longName: `Republic of Testland ${suffix}`,
    code: `TL-${suffix}`,
  };
};

/**
 * Generate the standard ID a Country gets from its name.
 * @param name - Country name.
 * @returns The Country standard ID.
 */
const countryStandardId = (name: string): string => {
  return generateStandardId(ENTITY_TYPE_LOCATION_COUNTRY, {
    name,
    x_opencti_location_type: ENTITY_TYPE_LOCATION_COUNTRY,
  });
};

/**
 * Create or upsert a Country, the way a worker does it when it ingests a bundle.
 * @param input - Country attributes.
 * @returns The created or upserted Country.
 */
const upsertCountry = async (input: Record<string, any>) => {
  const result = await createEntity(
    testContext,
    ADMIN_USER,
    {
      ...input,
      x_opencti_location_type: ENTITY_TYPE_LOCATION_COUNTRY,
    },
    ENTITY_TYPE_LOCATION_COUNTRY,
    { complete: true },
  );
  createdIds.add(result.element.internal_id);
  return result;
};

/**
 * List every Country that answers to one ID (internal, standard, STIX or alias ID).
 * @param id - ID to resolve.
 * @returns The Countries matching this ID.
 */
const countriesResolvingTo = async (id: string) => {
  const countries = await elFindByIds(
    testContext,
    ADMIN_USER,
    [id],
    { type: ENTITY_TYPE_LOCATION_COUNTRY },
  ) as BasicStoreEntity[];
  countries.forEach((country) => createdIds.add(country.internal_id));
  return countries;
};

afterAll(async () => {
  for (const id of createdIds) {
    await deleteElementById(testContext, ADMIN_USER, id, ENTITY_TYPE_LOCATION_COUNTRY).catch(() => {
      // Already merged or deleted by a previous scenario
    });
  }
});

describe('Country created from a country code that is an alias of another Country', () => {
  it('should upsert the Country holding the code as an alias instead of creating a new one', async () => {
    const { mainName, code } = buildCountryNames();

    const { element: main } = await upsertCountry({
      name: mainName,
      x_opencti_aliases: [code],
    });
    const { element: fromCode } = await upsertCountry({ name: code });

    expect(fromCode.internal_id).toBe(main.internal_id);
    expect(await countriesResolvingTo(countryStandardId(code))).toHaveLength(1);
  });

  it('should index a new alias when the name and the aliases change in the same update', async () => {
    const { mainName, longName, code } = buildCountryNames();

    const { element: main } = await upsertCountry({ name: mainName });
    await updateAttribute(testContext, ADMIN_USER, main.internal_id, ENTITY_TYPE_LOCATION_COUNTRY, [
      { key: 'name', value: [longName] },
      { key: 'x_opencti_aliases', value: [mainName, code] },
    ]);

    const updated = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, main.internal_id);

    expect(updated.x_opencti_aliases).toContain(code);
    expect(updated.i_aliases_ids).toContain(countryStandardId(code));

    const { element: fromCode } = await upsertCountry({ name: code });

    expect(fromCode.internal_id).toBe(main.internal_id);
    expect(await countriesResolvingTo(countryStandardId(code))).toHaveLength(1);
  });

  it('should keep the alias IDs in line with the stored aliases after an upsert renames the Country', async () => {
    const { mainName, longName, code } = buildCountryNames();

    const { element: main } = await upsertCountry({
      name: mainName,
      x_opencti_aliases: [longName, code],
    });
    await upsertCountry({
      name: longName,
      x_opencti_aliases: [mainName, code],
    });

    const renamed = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, main.internal_id);

    expect(renamed.name).toBe(longName);
    expect(renamed.i_aliases_ids).not.toContain(renamed.standard_id);
    expect([...(renamed.i_aliases_ids ?? [])].sort()).toEqual(generateAliasesId(renamed.x_opencti_aliases, renamed).sort());
  });
});
