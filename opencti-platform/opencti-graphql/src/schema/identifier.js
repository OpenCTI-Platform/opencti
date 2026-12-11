import { v4 as uuidv4, v5 as uuidv5 } from 'uuid';
import * as R from 'ramda';
import * as jsonpatch from 'fast-json-patch';
import jsonCanonicalize from 'canonicalize';
import { DatabaseError, FunctionalError, UnsupportedError } from '../config/errors';
import * as I from './internalObject';
import { isInternalObject } from './internalObject';
import * as D from './stixDomainObject';
import { isStixDomainObject, isStixObjectAliased } from './stixDomainObject';
import * as M from './stixMetaObject';
import { isStixMetaObject } from './stixMetaObject';
import * as C from './stixCyberObservable';
import { isStixCyberObservable, isStixCyberObservableHashedObservable } from './stixCyberObservable';
import { BASE_TYPE_RELATION, OASIS_NAMESPACE, OPENCTI_NAMESPACE, OPENCTI_PLATFORM_UUID, STIX_TYPE_RELATION, STIX_TYPE_SIGHTING } from './general';
import { isInternalRelationship } from './internalRelationship';
import { isStixCoreRelationship } from './stixCoreRelationship';
import { isStixSightingRelationship } from './stixSightingRelationship';
import { isEmptyField, isNotEmptyField, UPDATE_OPERATION_ADD, UPDATE_OPERATION_REMOVE } from '../database/utils';
import { now } from '../utils/format';
import { isBasicRelationship } from './stixRelationship';
import { convertTypeToStixType } from '../database/stix-2-1-converter';
import { INPUT_DST, INPUT_SRC, isStixRefRelationship } from './stixRefRelationship';
import { cleanObject } from '../database/stix-converter-utils';
import nconf from 'nconf';
import { pushAll } from '../utils/arrayUtil';
import { FUZZY_HASH_ALGORITHMS } from './fieldDataAdapter';

// region hashes
const MD5 = 'MD5';
const SHA_1 = 'SHA-1';
const SHA_256 = 'SHA-256';
const SHA_512 = 'SHA-512';
const SHA3_256 = 'SHA3-256';
const SHA3_512 = 'SHA3-512';
const SSDEEP = 'SSDEEP';
const SDHASH = 'SDHASH';
const TLSH = 'TLSH';
const LZJD = 'LZJD';
const transformObjectToUpperKeys = (data) => {
  return Object.fromEntries(Object.entries(data).map(([k, v]) => [k.toUpperCase(), v]));
};
const ALIASES_RULES = nconf.get('aliases_identifier_rules') ?? {};
export const INTERNAL_FROM_FIELD = 'i_relations_from';
export const INTERNAL_TO_FIELD = 'i_relations_to';
export const NAME_FIELD = 'name';
export const INNER_TYPE = 'opencti_type';
export const VALUE_FIELD = 'value';
export const FIRST_SEEN = 'first_seen';
export const LAST_SEEN = 'last_seen';
export const START_TIME = 'start_time';
export const STOP_TIME = 'stop_time';
export const VALID_FROM = 'valid_from';
export const FIRST_OBSERVED = 'first_observed';
export const LAST_OBSERVED = 'last_observed';
export const VALID_UNTIL = 'valid_until';
export const REVOKED = 'revoked';
export const X_MITRE_ID_FIELD = 'x_mitre_id';
export const X_DETECTION = 'x_opencti_detection';
export const X_WORKFLOW_ID = 'x_opencti_workflow_id';
export const X_CLOSING_REASON = 'x_opencti_closing_reason';
export const X_SCORE = 'x_opencti_score';
// endregion

export const normalizeName = (name) => {
  return (name || '').toLowerCase().trim();
};

export const MARKING_TLP_CLEAR_ID = '613f2e26-407d-48c7-9eca-b8e91df99dc9';
export const MARKING_TLP_CLEAR = `marking-definition--${MARKING_TLP_CLEAR_ID}`;
const MARKING_TLP_GREEN_ID = '34098fce-860f-48ae-8e50-ebd3cc5e41da';
export const MARKING_TLP_GREEN = `marking-definition--${MARKING_TLP_GREEN_ID}`;
const MARKING_TLP_AMBER_ID = 'f88d31f6-486f-44da-b317-01333bde0b82';
export const MARKING_TLP_AMBER = `marking-definition--${MARKING_TLP_AMBER_ID}`;
const MARKING_TLP_AMBER_STRICT_ID = '826578e1-40ad-459f-bc73-ede076f81f37';
export const MARKING_TLP_AMBER_STRICT = `marking-definition--${MARKING_TLP_AMBER_STRICT_ID}`;
const MARKING_TLP_RED_ID = '5e57c739-391a-4eb3-b6be-7d15ca92d5ed';
export const MARKING_TLP_RED = `marking-definition--${MARKING_TLP_RED_ID}`;
export const STATIC_MARKING_IDS = [
  MARKING_TLP_CLEAR,
  MARKING_TLP_GREEN,
  MARKING_TLP_AMBER,
  MARKING_TLP_AMBER_STRICT,
  MARKING_TLP_RED,
];
// The OASIS TLP 2.0 common objects (oasis-open/cti-stix-common-objects, extension tlp-2.0)
// use other ids than the static TLP markings above. Many STIX producers emit them:
// they are kept as other STIX ids of the matching static markings so every reference resolves.
export const MARKING_TLP_OASIS_V2_ALIASES = {
  [MARKING_TLP_CLEAR]: ['marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487'],
  [MARKING_TLP_GREEN]: ['marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb'],
  [MARKING_TLP_AMBER]: ['marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421'],
  [MARKING_TLP_AMBER_STRICT]: ['marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003'],
  [MARKING_TLP_RED]: ['marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1'],
};
export const getStaticMarkingAliasStixIds = (standardId) => {
  return MARKING_TLP_OASIS_V2_ALIASES[standardId] ?? [];
};
const STATIC_STANDARD_IDS = [
  { id: MARKING_TLP_CLEAR_ID, data: { definition_type: 'TLP', definition: 'TLP:WHITE' } },
  { id: MARKING_TLP_CLEAR_ID, data: { definition_type: 'TLP', definition: 'TLP:CLEAR' } },
  { id: MARKING_TLP_GREEN_ID, data: { definition_type: 'TLP', definition: 'TLP:GREEN' } },
  { id: MARKING_TLP_AMBER_ID, data: { definition_type: 'TLP', definition: 'TLP:AMBER' } },
  { id: MARKING_TLP_AMBER_STRICT_ID, data: { definition_type: 'TLP', definition: 'TLP:AMBER+STRICT' } },
  { id: MARKING_TLP_RED_ID, data: { definition_type: 'TLP', definition: 'TLP:RED' } },
];
const getStaticIdFromData = (data) => {
  const findStatic = R.find((s) => R.equals(s.data, data), STATIC_STANDARD_IDS);
  return findStatic?.id;
};

const stixBaseCyberObservableContribution = {
  definition: {
    // Observables
    [C.ENTITY_AUTONOMOUS_SYSTEM]: [{ src: 'number' }], // number
    [C.ENTITY_DIRECTORY]: [{ src: 'path' }], // path
    [C.ENTITY_DOMAIN_NAME]: [{ src: 'value' }], // value
    [C.ENTITY_EMAIL_ADDR]: [{ src: 'value' }], // value
    [C.ENTITY_EMAIL_MESSAGE]: [{ src: 'from', dest: 'from_ref' }, { src: 'subject' }, { src: 'body' }], // from_ref, subject, body
    [C.ENTITY_HASHED_OBSERVABLE_ARTIFACT]: [[{ src: 'hashes' }], [{ src: 'url' }]], // hashes, (!) payload_bin > Cause of volume
    [C.ENTITY_HASHED_OBSERVABLE_STIX_FILE]: [[{ src: 'hashes' }], [{ src: NAME_FIELD }]], // hashes, name, (!) extensions, parent_directory_ref
    [C.ENTITY_HASHED_OBSERVABLE_X509_CERTIFICATE]: [[{ src: 'hashes' }], [{ src: 'serial_number' }], [{ src: 'subject' }]], // hashes, serial_number
    [C.ENTITY_IPV4_ADDR]: [{ src: 'value' }], // value
    [C.ENTITY_IPV6_ADDR]: [{ src: 'value' }], // value
    [C.ENTITY_MAC_ADDR]: [{ src: 'value' }], // value
    [C.ENTITY_MUTEX]: [{ src: NAME_FIELD }], // name
    [C.ENTITY_NETWORK_TRAFFIC]: [ // start, (!) end, src_ref, dst_ref, src_port, dst_port, protocols, (!) extensions
      { src: 'start' },
      { src: 'end' },
      { src: INPUT_SRC, dest: 'src_ref' },
      { src: INPUT_DST, dest: 'dst_ref' },
      { src: 'src_port' },
      { src: 'dst_port' },
      { src: 'protocols' },
    ],
    [C.ENTITY_PROCESS]: [{ src: 'pid', dependencies: ['command_line'] }, { src: 'command_line' }], // v4
    [C.ENTITY_SOFTWARE]: [{ src: NAME_FIELD }, { src: 'cpe' }, { src: 'swid' }, { src: 'vendor' }, { src: 'version' }], // name, cpe, swid, vendor, version
    [C.ENTITY_URL]: [{ src: 'value' }], // value
    [C.ENTITY_USER_ACCOUNT]: [{ src: 'account_type' }, { src: 'user_id' }, { src: 'account_login' }], // account_type, user_id, account_login
    [C.ENTITY_WINDOWS_REGISTRY_KEY]: [{ src: 'attribute_key', dst: 'key' }, { src: 'values' }], // key, values
    // Added types
    [C.ENTITY_CRYPTOGRAPHIC_KEY]: [{ src: 'value' }],
    [C.ENTITY_CRYPTOGRAPHIC_WALLET]: [{ src: 'value' }],
    [C.ENTITY_HOSTNAME]: [{ src: 'value' }],
    [C.ENTITY_USER_AGENT]: [{ src: 'value' }],
    [C.ENTITY_TEXT]: [{ src: 'value' }],
    [C.ENTITY_BANK_ACCOUNT]: [{ src: 'iban' }],
    [C.ENTITY_PHONE_NUMBER]: [{ src: 'value' }],
    [C.ENTITY_CREDENTIAL]: [{ src: 'value' }],
    [C.ENTITY_TRACKING_NUMBER]: [{ src: 'value' }],
    [C.ENTITY_PAYMENT_CARD]: [{ src: 'card_number' }],
    [C.ENTITY_MEDIA_CONTENT]: [{ src: 'url' }],
    [C.ENTITY_SSH_KEY]: [{ src: 'fingerprint_sha256' }],
    [C.ENTITY_AI_PROMPT]: [{ src: 'value' }],
    [C.ENTITY_PERSONA]: [{ src: 'persona_name' }, { src: 'persona_type' }],
    [C.ENTITY_IMEI]: [{ src: 'value' }],
    [C.ENTITY_ICCID]: [{ src: 'value' }],
    [C.ENTITY_IMSI]: [{ src: 'value' }],
    // Types embedded
    [C.ENTITY_EMAIL_MIME_PART_TYPE]: [{ src: 'body' }, { src: 'content_type' }, { src: 'content_disposition' }],
    [C.ENTITY_WINDOWS_REGISTRY_VALUE_TYPE]: [{ src: 'name' }, { src: 'data' }, { src: 'data_type' }],
  },
  resolvers: {
    from(from) {
      return from?.standard_id;
    },
    [INPUT_SRC](src) {
      return src?.standard_id;
    },
    [INPUT_DST](dst) {
      return dst?.standard_id;
    },
    hashes(data) {
      // Uppercase the object keys (md5 == MD5)
      const hashes = transformObjectToUpperKeys(data);
      // Get the key from stix rules
      if (hashes[MD5]) return { [MD5]: hashes[MD5] };
      if (hashes[SHA_1]) return { [SHA_1]: hashes[SHA_1] };
      if (hashes[SHA_256]) return { [SHA_256]: hashes[SHA_256] };
      if (hashes[SHA_512]) return { [SHA_512]: hashes[SHA_512] };
      if (hashes[SHA3_256]) return { [SHA3_256]: hashes[SHA3_256] };
      if (hashes[SHA3_512]) return { [SHA3_512]: hashes[SHA3_512] };
      if (hashes[SSDEEP]) return { [SSDEEP]: hashes[SSDEEP] };
      if (hashes[SDHASH]) return { [SDHASH]: hashes[SDHASH] };
      if (hashes[TLSH]) return { [TLSH]: hashes[TLSH] };
      if (hashes[LZJD]) return { [LZJD]: hashes[LZJD] };
      return undefined;
    },
    name(value, data) {
      // Software names are case-insensitive for ID generation only (indexing keeps original case).
      // File names must stay case-sensitive (Linux file systems), Mutex stays as-is.
      if (data?.[INNER_TYPE] === C.ENTITY_SOFTWARE) {
        return R.is(String, value) ? value.toLowerCase() : value;
      }
      return value;
    },
  },
};

const stixBaseEntityContribution = {
  definition: {
    // Internal
    [I.ENTITY_TYPE_SETTINGS]: () => OPENCTI_PLATFORM_UUID,
    [I.ENTITY_TYPE_MIGRATION_STATUS]: () => uuidv4(),
    [I.ENTITY_TYPE_MIGRATION_REFERENCE]: [{ src: 'title' }, { src: 'timestamp' }],
    [I.ENTITY_TYPE_GROUP]: [{ src: NAME_FIELD }],
    [I.ENTITY_TYPE_ROLE]: [{ src: NAME_FIELD }],
    [I.ENTITY_TYPE_CAPABILITY]: [{ src: NAME_FIELD }],
    [I.ENTITY_TYPE_RULE_MANAGER]: () => uuidv4(),
    [I.ENTITY_TYPE_RULE]: () => uuidv4(),
    [I.ENTITY_TYPE_HISTORY]: () => uuidv4(),
    [I.ENTITY_TYPE_STATUS_TEMPLATE]: [{ src: NAME_FIELD }],
    [I.ENTITY_TYPE_STATUS]: [{ src: 'template_id' }, { src: 'type' }, { src: 'scope' }],
    [I.ENTITY_TYPE_FEED]: () => uuidv4(),
    [I.ENTITY_TYPE_TAXII_COLLECTION]: () => uuidv4(),
    [I.ENTITY_TYPE_BACKGROUND_TASK]: () => uuidv4(),
    [I.ENTITY_TYPE_RETENTION_RULE]: () => uuidv4(),
    [I.ENTITY_TYPE_SYNC]: () => uuidv4(),
    [I.ENTITY_TYPE_STREAM_COLLECTION]: () => uuidv4(),
    [I.ENTITY_TYPE_INTERNAL_FILE]: () => uuidv4(),
    [I.ENTITY_TYPE_WORK]: () => uuidv4(),
    [I.ENTITY_TYPE_THEME]: () => uuidv4(),
    // Stix Domain
    // Entities
    [D.ENTITY_TYPE_ATTACK_PATTERN]: [[{ src: X_MITRE_ID_FIELD }], [{ src: NAME_FIELD }]],
    [D.ENTITY_TYPE_CAMPAIGN]: [{ src: NAME_FIELD }],
    [D.ENTITY_TYPE_CONTAINER_NOTE]: [{ src: 'content' }, { src: 'created', dependencies: ['content'] }, { src: 'attribute_abstract', dependencies: ['content'] }],
    [D.ENTITY_TYPE_CONTAINER_OBSERVED_DATA]: [{ src: 'objects' }],
    [D.ENTITY_TYPE_CONTAINER_OPINION]: [{ src: 'opinion' }, { src: 'created', dependencies: ['opinion'] }],
    [D.ENTITY_TYPE_CONTAINER_REPORT]: [{ src: NAME_FIELD }, { src: 'published' }],
    [D.ENTITY_TYPE_COURSE_OF_ACTION]: [[{ src: X_MITRE_ID_FIELD }], [{ src: NAME_FIELD }]],
    [D.ENTITY_TYPE_IDENTITY_INDIVIDUAL]: [{ src: NAME_FIELD }, { src: 'identity_class', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_IDENTITY_SECTOR]: [{ src: NAME_FIELD }, { src: 'identity_class', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_IDENTITY_SYSTEM]: [{ src: NAME_FIELD }, { src: 'identity_class', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_INFRASTRUCTURE]: [{ src: NAME_FIELD }],
    [D.ENTITY_TYPE_INTRUSION_SET]: [{ src: NAME_FIELD }],
    [D.ENTITY_TYPE_LOCATION_CITY]: [{ src: NAME_FIELD }, { src: 'x_opencti_location_type', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_LOCATION_COUNTRY]: [{ src: NAME_FIELD }, { src: 'x_opencti_location_type', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_LOCATION_REGION]: [{ src: NAME_FIELD }, { src: 'x_opencti_location_type', dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_LOCATION_POSITION]: [[{ src: 'latitude' }, { src: 'longitude' }], [{ src: NAME_FIELD }]],
    [D.ENTITY_TYPE_MALWARE]: [{ src: NAME_FIELD }],
    [D.ENTITY_TYPE_THREAT_ACTOR_GROUP]: [{ src: NAME_FIELD }, { src: INNER_TYPE, dependencies: [NAME_FIELD] }],
    [D.ENTITY_TYPE_TOOL]: [{ src: NAME_FIELD }],
    [D.ENTITY_TYPE_INCIDENT]: [{ src: NAME_FIELD }, { src: 'created', dependencies: [NAME_FIELD] }],
    // Stix Meta
    [M.ENTITY_TYPE_MARKING_DEFINITION]: [{ src: 'definition', dependencies: ['definition_type'] }, { src: 'definition_type' }],
    [M.ENTITY_TYPE_LABEL]: [{ src: 'value' }],
    [M.ENTITY_TYPE_KILL_CHAIN_PHASE]: [{ src: 'phase_name' }, { src: 'kill_chain_name' }],
    [M.ENTITY_TYPE_EXTERNAL_REFERENCE]: [[{ src: 'url' }], [{ src: 'source_name', dependencies: ['external_id'] }, { src: 'external_id' }]],
  },
  resolvers: {
    name(data) {
      return normalizeName(data);
    },
    identity_class(data) {
      return normalizeName(data);
    },
    value(data) {
      return normalizeName(data);
    },
    // x_mitre_id is used as a discriminator for Attack Pattern and Course of Action ids.
    // Normalize it so MITRE-style identifiers (e.g. T1059 / t1059) deduplicate properly,
    // consistently with how name is normalized for vulnerabilities, etc.
    x_mitre_id(data) {
      return normalizeName(data);
    },
    definition(data) {
      return data.toUpperCase();
    },
    definition_type(data) {
      return data.toUpperCase();
    },
    published(data) {
      return data instanceof Date ? data.toISOString() : data;
    },
    first_observed(data) {
      return data instanceof Date ? data.toISOString() : data;
    },
    last_observed(data) {
      return data instanceof Date ? data.toISOString() : data;
    },
    objects(data) {
      return data.map((o) => o.standard_id).sort();
    },
  },
};

const stixBaseRelationshipContribution = {
  definition: {
    relationship: [
      { src: 'relationship_type' },
      { src: 'from', dest: 'source_ref', dependencies: ['to'] }, { src: 'to', dest: 'target_ref', dependencies: ['from'] },
      { src: 'start_time' }, { src: 'stop_time' },
    ],
  },
  resolvers: {
    from(from) {
      return from?.standard_id;
    },
    to(to) {
      return to?.standard_id;
    },
  },
};

const stixBaseSightingContribution = {
  definition: {
    sighting: [
      { src: 'relationship_type', dest: 'type' },
      { src: 'from', dest: 'sighting_of_ref', dependencies: ['to'] }, { src: 'to', dest: 'where_sighted_refs', dependencies: ['from'] },
      { src: 'first_seen' }, { src: 'last_seen' },
    ],
  },
  resolvers: {
    relationship_type() {
      return STIX_TYPE_SIGHTING;
    },
    from(from) {
      return from?.standard_id;
    },
    to(to) {
      return [to?.standard_id];
    },
  },
};

const identifierContributions = [
  stixBaseCyberObservableContribution,
  stixBaseEntityContribution,
  stixBaseRelationshipContribution,
  stixBaseSightingContribution,
];
export const isSupportedStixType = (stixType) => [...identifierContributions.map((identifier) => Object.keys(identifier.definition)).flat()
  .map((type) => type.toLowerCase()), 'identity', 'location', 'file', 'relationship', 'sighting', 'threat-actor'].includes(stixType);
export const registerModelIdentifier = (identifier) => {
  identifierContributions.push(identifier);
};

const resolveContribution = (type) => {
  const finder = (c) => Object.keys(c.definition).includes(type);
  const ident = identifierContributions.find(finder);
  if (!ident) {
    throw UnsupportedError(`Type ${type} has not available resolution`);
  }
  return ident;
};
export const idGen = (type, data, namespace) => {
  // If empty data, generate an error message
  if (isEmptyField(data)) {
    const contrib = resolveContribution(type);
    const properties = contrib.definition[type].flat();
    const missingKeys = properties.flat().map((p) => p.src).join(' - ');
    throw FunctionalError(`Missing required elements for ${type} creation (${missingKeys})`, { properties });
  }
  // In some cases like TLP, standard id are fixed by the community
  const findStaticId = getStaticIdFromData(data);
  if (findStaticId) {
    return findStaticId;
  }
  // If everything standard, generate the id from the data
  const dataCanonicalize = jsonCanonicalize(data);
  return uuidv5(dataCanonicalize, namespace);
};
export const idGenFromData = (type, data) => {
  const dataCanonicalize = jsonCanonicalize(data);
  const uuid = uuidv5(dataCanonicalize, OPENCTI_NAMESPACE);
  return `${convertTypeToStixType(type)}--${uuid}`;
};

export const allFieldsContributingToStandardId = (instance) => {
  const instanceType = instance.entity_type;
  const isRelation = instance.base_type === BASE_TYPE_RELATION;
  if (isRelation) return false;
  const contrib = resolveContribution(instanceType);
  const properties = contrib.definition[instanceType];
  if (!properties) {
    throw DatabaseError(`Unknown definition for type ${instanceType}`);
  }
  // Handle specific case of dedicated generation function
  if (!Array.isArray(properties)) {
    return [];
  }
  // Handle specific case of all
  if (properties.length === 0) {
    return null;
  }
  return R.map((t) => t.src, R.flatten(properties));
};

export const fieldsContributingToStandardId = (instance, keys) => {
  const allFields = allFieldsContributingToStandardId(instance);
  if (allFields === null) return keys;
  const targetKeys = R.map((k) => (k.includes('.') ? R.head(k.split('.')) : k), keys);
  return R.filter((p) => R.includes(p, targetKeys), allFields);
};
export const isFieldContributingToStandardId = (instance, keys) => {
  const keysIncluded = fieldsContributingToStandardId(instance, keys);
  return keysIncluded.length > 0;
};
const filteredIdContributions = (contrib, way, data) => {
  const propertiesToKeep = R.flatten(R.map((t) => t.src, way));
  const dataRelated = R.pick(propertiesToKeep, data);
  if (R.isEmpty(dataRelated)) {
    return {};
  }
  const objectData = {};
  const entries = Object.entries(dataRelated);
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    const [key, value] = entry;
    const prop = R.find((e) => R.includes(key, e.src), way);
    const { src, dest, dependencies = [] } = prop;
    const dataDependencies = Object.values(R.pickAll(dependencies, data));
    const isEmptyValueInDependencies = dataDependencies.filter((n) => isEmptyField(n)).length !== 0;
    if (isEmptyValueInDependencies) {
      return {};
    }
    const destKey = dest || src;
    const resolver = contrib.resolvers[src];
    if (resolver) {
      // Pass the full data as a second argument so resolvers can discriminate on the entity type
      // (available through the INNER_TYPE / opencti_type key injected in generateDataUUID).
      objectData[destKey] = value ? resolver(value, data) : value;
    } else {
      objectData[destKey] = R.is(String, value) ? value.trim() : value;
    }
  }
  return R.filter((keyValue) => !R.isEmpty(keyValue) && !R.isNil(keyValue), objectData);
};

const generateDataUUID = (type, input) => {
  const data = { ...input, opencti_type: type }; // Enforce type
  // Exclude fuzzy hash algorithms from standard ID generation to prevent
  // different files with the same fuzzy hash (e.g. empty files) from
  // collapsing into one observable via the primary-ID resolver.
  if (data.hashes) {
    data.hashes = Object.fromEntries(
      Object.entries(data.hashes).filter(
        ([k]) => !FUZZY_HASH_ALGORITHMS.includes(k.toUpperCase())
      )
    );
    if (Object.keys(data.hashes).length === 0) {
      delete data.hashes;
    }
  }
  const contrib = resolveContribution(type);
  const properties = contrib.definition[type];
  if (!properties) {
    throw DatabaseError(`Unknown definition for type ${type}`);
  }
  // Handle specific case of dedicated generation function
  if (!Array.isArray(properties)) {
    return { data: properties(), way: properties };
  }
  if (properties.length === 0) {
    return { data, way: properties };
  }
  // In same case ID have multiple possibility for his generation.
  const dataWay = {};
  const haveDiffWays = Array.isArray(R.head(properties));
  if (haveDiffWays) {
    for (let index = 0; index < properties.length; index += 1) {
      const way = properties[index];
      const uuid = filteredIdContributions(contrib, way, data);
      if (!R.isEmpty(uuid)) {
        dataWay.way = way;
        dataWay.data = uuid;
        break; // Stop as soon as a correct id is found
      }
    }
  } else {
    dataWay.way = properties;
    dataWay.data = filteredIdContributions(contrib, properties, data);
  }
  return dataWay;
};

export const isStandardIdSameWay = (previousInstance, updatedInstance) => {
  const { way: previousWay } = generateDataUUID(previousInstance.entity_type, previousInstance);
  const { way: currentWay } = generateDataUUID(updatedInstance.entity_type, updatedInstance);
  return R.equals(previousWay, currentWay);
};

const isStandardIdChanged = (previous, updated, operation) => {
  // If the way change, is not an upgrade
  if (!isStandardIdSameWay(previous, updated)) {
    return false;
  }
  // If same way, test if only adding is part of operation
  const cleanPrevious = cleanObject(previous);
  const { way: previousWay } = generateDataUUID(previous.entity_type, cleanPrevious);
  const dataPrevious = R.fromPairs(Object.entries(cleanPrevious).filter(([k]) => previousWay.map((w) => w.src).includes(k)));
  const cleanUpdated = cleanObject(updated);
  const { way: currentWay } = generateDataUUID(updated.entity_type, cleanUpdated);
  const dataUpdated = R.fromPairs(Object.entries(cleanUpdated).filter(([k]) => currentWay.map((w) => w.src).includes(k)));
  const patch = jsonpatch.compare(dataPrevious, dataUpdated);
  const numberOfOperations = patch.length;
  // If no operations, standard id will not change
  if (numberOfOperations === 0) {
    return false;
  }
  const numberOfUpgrade = patch.filter((p) => p.op === operation).length;
  return numberOfOperations === numberOfUpgrade;
};
export const isStandardIdUpgraded = (previous, updated) => {
  return isStandardIdChanged(previous, updated, UPDATE_OPERATION_ADD);
};
export const isStandardIdDowngraded = (previous, updated) => {
  return isStandardIdChanged(previous, updated, UPDATE_OPERATION_REMOVE);
};

const generateStixUUID = (type, data) => {
  const { data: dataUUID } = generateDataUUID(type, data);
  return idGen(type, dataUUID, OASIS_NAMESPACE);
};
const generateObjectUUID = (type, data) => {
  const { data: dataUUID } = generateDataUUID(type, data);
  return idGen(type, dataUUID, OPENCTI_NAMESPACE);
};

const generateObjectId = (type, data) => {
  const uuid = generateObjectUUID(type, data);
  return `${convertTypeToStixType(type)}--${uuid}`;
};
const generateStixId = (type, data) => {
  const uuid = generateStixUUID(type, data);
  return `${convertTypeToStixType(type)}--${uuid}`;
};

export const generateInternalId = () => uuidv4();
export const generateWorkId = (connectorId) => {
  const timestamp = now();
  return { id: `work_${connectorId}_${timestamp}`, timestamp };
};
export const generateFileIndexId = (fileId) => {
  return uuidv5(fileId, OPENCTI_NAMESPACE);
};
export const generateStandardId = (type, data) => {
  // Entities
  if (isStixMetaObject(type)) return generateStixId(type, data);
  if (isStixDomainObject(type)) return generateStixId(type, data);
  if (isStixCyberObservable(type)) {
    try {
      return generateStixId(type, data);
    } catch (e) {
      if (e instanceof FunctionalError) {
        // No identifying attributes remain after excluding fuzzy hashes;
        // return undefined so callers can fall back to other identifiers.
        return undefined;
      }
      throw e;
    }
  }
  if (isInternalObject(type)) return generateObjectId(type, data);
  // Relations
  if (isInternalRelationship(type)) return `internal-relationship--${generateInternalId()}`;
  if (isStixRefRelationship(type)) return `relationship-meta--${generateInternalId()}`;
  if (isStixCoreRelationship(type)) return generateStixId('relationship', data);
  if (isStixSightingRelationship(type)) return generateStixId('sighting', data);
  // Unknown
  throw UnsupportedError(`${type} is not supported by the platform`);
};
export const getInferredStandardIdPrefix = (type) => {
  if (isStixCoreRelationship(type)) return STIX_TYPE_RELATION;
  if (isStixSightingRelationship(type)) return STIX_TYPE_SIGHTING;
  return undefined;
};
// Built from the internal_id (uuid v4) so an inferred relationship never shares the standard_id of a direct one
export const generateInferredStandardId = (type, internalId) => {
  const prefix = getInferredStandardIdPrefix(type);
  return prefix ? `${prefix}--${internalId}` : undefined;
};
export const generateAliasesId = (rawAliases, instance) => {
  if (isEmptyField(instance.entity_type)) {
    throw UnsupportedError('Cant generate alias without entity type ', { instance });
  }
  if (!isStixObjectAliased(instance.entity_type)) {
    return [];
  }
  const aliases = R.uniq(rawAliases.filter((a) => isNotEmptyField(a)).map((a) => a.trim()));
  // Alias is an identifier only if the alias rules are respected.
  const regexpEntityRules = ALIASES_RULES[instance.entity_type.toLowerCase()] ?? [];
  const filteredAliases = regexpEntityRules.length > 0
    ? aliases.filter((alias) => regexpEntityRules.some((rule) => RegExp(rule).test(alias))) : aliases;
  // Generate ids for each remaining alias
  return R.uniq(filteredAliases.map((alias) => {
    const instanceWithAliasAsName = { ...instance, name: alias };
    return generateStandardId(instance.entity_type, instanceWithAliasAsName);
  }));
};
export const generateAliasesIdsForInstance = (instance) => {
  const aliases = [...(instance.aliases || []), ...(instance.x_opencti_aliases || [])];
  return generateAliasesId(aliases, instance);
};

export const generateHashedObservableStandardIds = (instance) => {
  const { entity_type } = instance;
  const ids = [];
  if (isStixCyberObservableHashedObservable(entity_type)) {
    if (instance.hashes) {
      const hashIds = Object.entries(instance.hashes)
        .filter(([hashKey]) => !FUZZY_HASH_ALGORITHMS.includes(hashKey.toUpperCase()))
        .flatMap(([hashKey, hashValue]) => {
          if (!hashValue) return [];
          return generateStandardId(entity_type, {
            hashes: { [hashKey]: hashValue },
          });
        });
      pushAll(ids, hashIds);
    }
  }
  return ids;
};

const getHashIds = (type, hashes) => {
  const ids = [];
  if (isStixCyberObservableHashedObservable(type) && isNotEmptyField(hashes)) {
    const hashIds = Object.entries(hashes)
      .filter(([hashKey]) => !FUZZY_HASH_ALGORITHMS.includes(hashKey.toUpperCase()))
      .map(([, s]) => s)
      .filter((s) => isNotEmptyField(s));
    pushAll(ids, hashIds);
  }
  return ids;
};
export const getInstanceIds = (instance, withoutInternal = false) => {
  const ids = [];
  if (!withoutInternal) {
    ids.push(instance.internal_id);
  }
  ids.push(instance.standard_id);
  if (instance.x_opencti_stix_ids) {
    pushAll(ids, instance.x_opencti_stix_ids);
  }
  pushAll(ids, generateAliasesIdsForInstance(instance));
  pushAll(ids, getHashIds(instance.entity_type, instance.hashes));
  return R.uniq(ids);
};
export const getInputIds = (type, input, fromRule) => {
  const ids = [input.standard_id || generateStandardId(type, input)];
  if (isNotEmptyField(input.internal_id)) {
    ids.push(input.internal_id);
  }
  if (isNotEmptyField(input.stix_id)) {
    ids.push(input.stix_id);
  }
  if (isNotEmptyField(input.x_opencti_stix_ids)) {
    pushAll(ids, input.x_opencti_stix_ids);
  }
  pushAll(ids, generateAliasesIdsForInstance(input));
  pushAll(ids, getHashIds(type, input.hashes));
  pushAll(ids, generateHashedObservableStandardIds(input));
  // Inference can only be created once, locking the combination
  if (fromRule && isBasicRelationship(type)) {
    ids.push(`${input.from.internal_id}-${type}-${input.to.internal_id}`);
    ids.push(`${input.to.internal_id}-${type}-${input.from.internal_id}`);
  }
  // Return list of unique ids to lock
  return R.uniq(ids);
};
