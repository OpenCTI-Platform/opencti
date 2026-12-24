import { beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { v4 as uuid } from 'uuid';
import { USER_PARTICIPATE, type UserTestData } from '../../utils/testQuery';
import { queryAsAdminWithSuccess, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';

const FILTERS_REPRESENTATIVES_QUERY = gql`
  query filtersRepresentatives($filters: FilterGroup!) {
    filtersRepresentatives(filters: $filters) {
      id
      value
      entity_type
    }
  }
`;

// The filters of the front hold internal ids
const INTERNAL_ID_QUERY = gql`
  query internalId($id: String!) {
    stixObjectOrStixRelationship(id: $id) {
      ... on BasicObject {
        id
      }
      ... on BasicRelationship {
        id
      }
    }
  }
`;

// Data of DATA-TEST-STIX2_v2.json: nothing is created, so that the counters of the stream events are left unchanged
const MALWARE_STIX_ID = 'malware--faa5b705-cf44-4e50-8472-29e5fec43c3c'; // Paradise Ransomware
const SIGHTING_STIX_ID = 'sighting--ee20065d-2555-424f-ad9e-0f8428623c75'; // an indicator sighted by CIRCL
// Paradise Ransomware uses Spear phishing messages with malicious links: the relationship has no marking,
// its target has a statement marking that the users of the green group are not granted
const RELATIONSHIP_STIX_ID = 'relationship--e35b3fc1-47f3-4ccb-a8fe-65a0864edd02';

interface FilterRepresentative {
  id: string;
  value: string | null;
  entity_type: string | null;
}

const objectsFilter = (values: string[]) => ({
  mode: 'and',
  filters: [{ key: 'objects', values, operator: 'eq', mode: 'or' }],
  filterGroups: [],
});

const findRepresentatives = async (values: string[], user?: UserTestData): Promise<FilterRepresentative[]> => {
  const request = { query: FILTERS_REPRESENTATIVES_QUERY, variables: { filters: objectsFilter(values) } };
  const result = user ? await queryAsUserWithSuccess(user, request) : await queryAsAdminWithSuccess(request);
  return result.data?.filtersRepresentatives;
};

describe('BasicObject resolver standard behavior', () => {
  let malwareId: string;
  let sightingId: string;
  let relationshipId: string;

  beforeAll(async () => {
    const findInternalId = async (id: string): Promise<string> => {
      const result = await queryAsAdminWithSuccess({ query: INTERNAL_ID_QUERY, variables: { id } });
      return result.data?.stixObjectOrStixRelationship.id;
    };
    [malwareId, sightingId, relationshipId] = await Promise.all([
      findInternalId(MALWARE_STIX_ID),
      findInternalId(SIGHTING_STIX_ID),
      findInternalId(RELATIONSHIP_STIX_ID),
    ]);
  });

  describe('filtersRepresentatives', () => {
    it('should resolve an entity by its representative', async () => {
      const [malware] = await findRepresentatives([malwareId]);
      expect(malware).toEqual({ id: malwareId, value: 'Paradise Ransomware', entity_type: 'Malware' });
    });

    it('should resolve a sighting by the names of its ends', async () => {
      const [sighting] = await findRepresentatives([sightingId]);
      expect(sighting.id).toEqual(sightingId);
      expect(sighting.entity_type).toEqual(STIX_SIGHTING_RELATIONSHIP);
      expect(sighting.value).toMatch(/ ➡️ CIRCL$/);
    });

    it('should resolve a stix core relationship by the names of its ends', async () => {
      const [relationship] = await findRepresentatives([relationshipId]);
      expect(relationship).toEqual({
        id: relationshipId,
        value: 'Paradise Ransomware ➡️ [T1369] Spear phishing messages with malicious links',
        entity_type: 'uses',
      });
    });

    it('should resolve the entities and the relationships of the same filter', async () => {
      const representatives = await findRepresentatives([malwareId, sightingId, relationshipId]);
      expect(representatives.map((r) => r.id).sort()).toEqual([malwareId, sightingId, relationshipId].sort());
      expect(representatives.every((r) => r.value && r.entity_type)).toBe(true);
    });

    it('should not resolve an unknown id', async () => {
      const unknownId = uuid();
      const [unknown] = await findRepresentatives([unknownId]);
      expect(unknown).toEqual({ id: unknownId, value: null, entity_type: null });
    });

    it('should hide the name of an end the user cannot access', async () => {
      const [relationship] = await findRepresentatives([relationshipId], USER_PARTICIPATE);
      expect(relationship.value).toEqual('Paradise Ransomware ➡️ Restricted');
    });
  });
});
