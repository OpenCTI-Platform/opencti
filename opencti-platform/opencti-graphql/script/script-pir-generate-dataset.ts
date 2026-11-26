import fs from 'node:fs';
import path from 'node:path';

// Synthetic STIX 2.1 dataset for the PIR rules POC (performance and feasibility on big PIRs).
//
// Usage, from opencti-platform/opencti-graphql (the arguments are forwarded by "script:exec"):
//   yarn script:exec script-pir-generate-dataset --scale=1 --seed=1
//
// - scale: number of units, default 1. Counts per unit are listed in UNIT_COUNTS below.
// - seed: seed of the pseudo random generator, default 1. The same scale and seed give the same file.
//
// It writes tests/data/pir-bench-<scale>.json (never commit it: it is excluded in .git/info/exclude).
// Import it on a running platform (worker started):
//   yarn script:exec script-insert-dataset --datasets=pir-bench-1
// Then create the bench PIRs: yarn script:exec script-pir-bench --rescan-days=1
//
// Every entity name starts with PIRB- so that the bench script can find it by name.
// The sector tree and the two countries are not scaled: the PIRs refer to them by name.

const NAME_PREFIX = 'PIRB-';
const LABEL = 'pirb-x';
const FIXED_DATE = '2025-01-01T00:00:00.000Z';
const BIG_REPORT_REFS = 10000;
const MIN_REPORT_REFS = 20;
const MAX_REPORT_REFS = 200;

// Counts per unit of scale.
const UNIT_COUNTS = {
  actors: 20, // half intrusion sets, half threat actors
  personalGainActors: 5,
  campaigns: 20,
  malware: 100,
  spywareMalware: 10,
  trojanMalware: 10,
  attackPatterns: 200,
  vulnerabilities: 1000,
  labelledVulnerabilities: 50,
  software: 200,
  indicators: 300,
  reports: 100,
  sightings: 200,
};

// Relationships created per entity of the source type, each one with a distinct target.
const REL_PER_SOURCE = {
  actorUsesMalware: 5,
  actorUsesAttackPattern: 15,
  actorTargetsVulnerability: 10,
  actorTargetsLocation: 3,
  campaignUsesMalware: 3,
  campaignTargetsLocation: 2,
  malwareUsesAttackPattern: 15,
  malwareExploitsVulnerability: 20,
  malwareTargetsVulnerability: 10,
  malwareTargetsLocation: 2,
  softwareHasVulnerability: 10,
  indicatorIndicatesMalware: 2,
};

// The 12 ATT&CK tactics the attack patterns are spread over.
const TACTICS = [
  'reconnaissance',
  'resource-development',
  'initial-access',
  'execution',
  'persistence',
  'privilege-escalation',
  'defense-evasion',
  'credential-access',
  'discovery',
  'lateral-movement',
  'collection',
  'command-and-control',
];

// Standard malware types given to the malware that are neither spyware nor trojan.
const OTHER_MALWARE_TYPES = ['ransomware', 'backdoor', 'bot', 'dropper', 'downloader', 'worm', 'keylogger', 'rootkit'];

const PRODUCTS = [
  ['google', 'chrome'],
  ['openssl', 'openssl'],
  ['mozilla', 'firefox'],
  ['nginx', 'nginx'],
  ['microsoft', 'edge'],
  ['apache', 'httpd'],
];

type StixObject = Record<string, unknown> & { id: string; type: string };

/**
 * Read the value of a "--name=value" argument.
 *
 * @param name The name of the argument, without the leading dashes.
 * @param defaultValue The value to return when the argument is absent or empty.
 * @returns The value of the argument.
 */
const readArg = (name: string, defaultValue: string): string => {
  const arg = process.argv.find((a) => a.startsWith(`--${name}=`));
  const value = arg?.split('=')[1];

  return value && value.length > 0 ? value : defaultValue;
};

/**
 * Build a small seeded pseudo random generator (mulberry32).
 *
 * @param seed The seed.
 * @returns A function returning a float in [0, 1) at each call.
 */
const buildRandom = (seed: number): () => number => {
  let state = seed >>> 0;

  return () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);

    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

const SCALE = Number.parseInt(readArg('scale', '1'), 10);
const SEED = Number.parseInt(readArg('seed', '1'), 10);
const random = buildRandom(SEED);

/**
 * Pick an integer in [0, max).
 *
 * @param max The exclusive upper bound.
 * @returns An integer.
 */
const randomInt = (max: number): number => Math.floor(random() * max);

/**
 * Build a standard looking STIX id with the seeded generator (uuid v4 layout), so that it is deterministic.
 *
 * @param type The STIX type.
 * @returns An id like type--uuid.
 */
const buildStixId = (type: string): string => {
  const digits = Array.from({ length: 32 }, () => randomInt(16).toString(16));
  digits[12] = '4';
  digits[16] = ['8', '9', 'a', 'b'][randomInt(4)];
  const uuid = [
    digits.slice(0, 8).join(''),
    digits.slice(8, 12).join(''),
    digits.slice(12, 16).join(''),
    digits.slice(16, 20).join(''),
    digits.slice(20, 32).join(''),
  ].join('-');

  return `${type}--${uuid}`;
};

/**
 * Pick n distinct elements of a list (partial Fisher-Yates), all of them if the list is smaller.
 *
 * @param list The list to pick from.
 * @param n The number of elements to pick.
 * @returns The picked elements.
 */
const pickDistinct = <T>(list: T[], n: number): T[] => {
  const copy = [...list];
  const count = Math.min(n, copy.length);
  for (let i = 0; i < count; i += 1) {
    const j = i + randomInt(copy.length - i);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }

  return copy.slice(0, count);
};

/**
 * Format an index as the zero padded number used in the names.
 *
 * @param index The 0-based index.
 * @returns The 1-based number on 4 digits.
 */
const num = (index: number): string => String(index + 1).padStart(4, '0');

/**
 * Build the common properties of a STIX domain object.
 *
 * @param type The STIX type.
 * @param name The name of the object.
 * @returns The common properties.
 */
const buildBase = (type: string, name: string) => ({
  type,
  spec_version: '2.1',
  id: buildStixId(type),
  created: FIXED_DATE,
  modified: FIXED_DATE,
  name,
});

/**
 * Generate the dataset.
 *
 * @returns The objects of the bundle, and the ids of the objects a report can reference.
 */
const generate = () => {
  const objects: StixObject[] = [];
  const referenceable: string[] = [];

  /**
   * Add an entity to the bundle.
   *
   * @param object The entity.
   * @returns The entity.
   */
  const addEntity = (object: StixObject): StixObject => {
    objects.push(object);
    referenceable.push(object.id);

    return object;
  };

  /**
   * Add a relationship to the bundle.
   *
   * @param source The source object.
   * @param type The relationship type.
   * @param target The target object.
   */
  const addRelationship = (source: StixObject, type: string, target: StixObject) => {
    const relationship: StixObject = {
      type: 'relationship',
      spec_version: '2.1',
      id: buildStixId('relationship'),
      created: FIXED_DATE,
      modified: FIXED_DATE,
      relationship_type: type,
      source_ref: source.id,
      target_ref: target.id,
    };
    objects.push(relationship);
    referenceable.push(relationship.id);
  };

  /**
   * Add, for each source, a relationship of one type to distinct random targets.
   *
   * @param sources The source objects.
   * @param type The relationship type.
   * @param targets The candidate targets.
   * @param perSource The number of targets per source.
   */
  const addRelationships = (sources: StixObject[], type: string, targets: StixObject[], perSource: number) => {
    sources.forEach((source) => {
      pickDistinct(targets, perSource).forEach((target) => addRelationship(source, type, target));
    });
  };

  // Sector tree and countries (not scaled).
  const financial = addEntity({
    ...buildBase('identity', `${NAME_PREFIX}Financial Services`),
    identity_class: 'class',
  });
  const banking = addEntity({
    ...buildBase('identity', `${NAME_PREFIX}Banking`),
    identity_class: 'class',
  });
  addRelationship(banking, 'part-of', financial);
  const countries = ['France', 'Spain'].map((country) => addEntity({
    ...buildBase('location', `${NAME_PREFIX}${country}`),
    x_opencti_location_type: 'Country',
  }));
  const locations = [financial, banking, ...countries];

  // Intrusion sets and threat actors, one in four is financially motivated.
  const actorCount = UNIT_COUNTS.actors * SCALE;
  const intrusionSetCount = actorCount / 2;
  const actors: StixObject[] = [];
  for (let i = 0; i < actorCount; i += 1) {
    const isIntrusionSet = i < intrusionSetCount;
    const type = isIntrusionSet ? 'intrusion-set' : 'threat-actor';
    const nameIndex = isIntrusionSet ? i : i - intrusionSetCount;
    const kindName = isIntrusionSet ? 'IntrusionSet' : 'ThreatActor';
    actors.push(addEntity({
      ...buildBase(type, `${NAME_PREFIX}${kindName}-${num(nameIndex)}`),
      ...(isIntrusionSet ? {} : { threat_actor_types: ['crime-syndicate'] }),
      primary_motivation: i % (actorCount / (UNIT_COUNTS.personalGainActors * SCALE)) === 0 ? 'personal-gain' : 'ideology',
    }));
  }
  const intrusionSets = actors.slice(0, intrusionSetCount);
  const threatActors = actors.slice(intrusionSetCount);

  const campaigns = Array.from({ length: UNIT_COUNTS.campaigns * SCALE }, (_, i) => addEntity(buildBase('campaign', `${NAME_PREFIX}Campaign-${num(i)}`)));

  const malwareCount = UNIT_COUNTS.malware * SCALE;
  const spywareCount = UNIT_COUNTS.spywareMalware * SCALE;
  const trojanCount = UNIT_COUNTS.trojanMalware * SCALE;
  const malwares = Array.from({ length: malwareCount }, (_, i) => {
    let malwareType = OTHER_MALWARE_TYPES[i % OTHER_MALWARE_TYPES.length];
    if (i < spywareCount) {
      malwareType = 'spyware';
    } else if (i < spywareCount + trojanCount) {
      malwareType = 'trojan';
    }

    return addEntity({
      ...buildBase('malware', `${NAME_PREFIX}Malware-${num(i)}`),
      is_family: true,
      malware_types: [malwareType],
    });
  });

  // Attack patterns: one tactic each, and a second one for a quarter of them.
  const attackPatterns = Array.from({ length: UNIT_COUNTS.attackPatterns * SCALE }, (_, i) => {
    const phases = [TACTICS[i % TACTICS.length]];
    if (i % 4 === 0) {
      phases.push(TACTICS[(i + 5) % TACTICS.length]);
    }

    return addEntity({
      ...buildBase('attack-pattern', `${NAME_PREFIX}AttackPattern-${num(i)}`),
      kill_chain_phases: phases.map((phase) => ({
        kill_chain_name: 'mitre-attack',
        phase_name: phase,
      })),
    });
  });

  // Vulnerabilities, a few of them labelled and about AI so that text and label rules can match.
  const labelledStep = Math.floor(UNIT_COUNTS.vulnerabilities / UNIT_COUNTS.labelledVulnerabilities);
  const vulnerabilities = Array.from({ length: UNIT_COUNTS.vulnerabilities * SCALE }, (_, i) => {
    const isLabelled = i % labelledStep === 0;

    return addEntity({
      ...buildBase('vulnerability', `${NAME_PREFIX}Vulnerability-${num(i)}`),
      description: isLabelled
        ? 'Synthetic vulnerability found in a machine learning pipeline.'
        : 'Synthetic vulnerability of the PIR benchmark dataset.',
      ...(isLabelled ? { labels: [LABEL] } : {}),
    });
  });

  const softwares = Array.from({ length: UNIT_COUNTS.software * SCALE }, (_, i) => {
    const [vendor, product] = PRODUCTS[i % PRODUCTS.length];

    return addEntity({
      type: 'software',
      spec_version: '2.1',
      id: buildStixId('software'),
      name: `${NAME_PREFIX}Software-${num(i)}`,
      vendor,
      version: `${1 + (i % 50)}.${i % 10}.0`,
      x_opencti_product: product,
    });
  });

  // Indicators: the name ends with an email like domain so that string rules have something to match.
  const indicators = Array.from({ length: UNIT_COUNTS.indicators * SCALE }, (_, i) => {
    let domain = 'other.net';
    if (i % 3 === 0) {
      domain = 'acme.com';
    } else if (i % 7 === 1) {
      domain = 'acme.fr';
    }

    return addEntity({
      ...buildBase('indicator', `${NAME_PREFIX}Indicator-${num(i)}@${domain}`),
      pattern: `[domain-name:value = 'pirb-${num(i)}.example.com']`,
      pattern_type: 'stix',
      valid_from: FIXED_DATE,
      x_opencti_main_observable_type: 'Domain-Name',
    });
  });

  // Relationships.
  const intrusionSetsAndActors = actors;
  addRelationships(intrusionSetsAndActors, 'uses', malwares, REL_PER_SOURCE.actorUsesMalware);
  addRelationships(intrusionSetsAndActors, 'uses', attackPatterns, REL_PER_SOURCE.actorUsesAttackPattern);
  addRelationships(intrusionSetsAndActors, 'targets', vulnerabilities, REL_PER_SOURCE.actorTargetsVulnerability);
  addRelationships(intrusionSetsAndActors, 'targets', locations, REL_PER_SOURCE.actorTargetsLocation);
  addRelationships(campaigns, 'uses', malwares, REL_PER_SOURCE.campaignUsesMalware);
  addRelationships(campaigns, 'targets', locations, REL_PER_SOURCE.campaignTargetsLocation);
  addRelationships(malwares, 'uses', attackPatterns, REL_PER_SOURCE.malwareUsesAttackPattern);
  addRelationships(malwares, 'targets', locations, REL_PER_SOURCE.malwareTargetsLocation);
  addRelationships(softwares, 'has', vulnerabilities, REL_PER_SOURCE.softwareHasVulnerability);
  addRelationships(indicators, 'indicates', malwares, REL_PER_SOURCE.indicatorIndicatesMalware);
  // Malware exploit some vulnerabilities and target others (distinct ones).
  malwares.forEach((malware) => {
    const picked = pickDistinct(
      vulnerabilities,
      REL_PER_SOURCE.malwareExploitsVulnerability + REL_PER_SOURCE.malwareTargetsVulnerability,
    );
    picked.forEach((vulnerability, i) => {
      const type = i < REL_PER_SOURCE.malwareExploitsVulnerability ? 'exploits' : 'targets';
      addRelationship(malware, type, vulnerability);
    });
  });
  // Each campaign is attributed to an actor, each intrusion set to the threat actor with the same rank.
  campaigns.forEach((campaign, i) => addRelationship(campaign, 'attributed-to', actors[i % actors.length]));
  intrusionSets.forEach((intrusionSet, i) => addRelationship(intrusionSet, 'attributed-to', threatActors[i]));
  // Each indicator also indicates one actor.
  indicators.forEach((indicator) => addRelationship(indicator, 'indicates', actors[randomInt(actors.length)]));

  // Sightings of malware, intrusion sets and indicators, one in ten is a false positive.
  const sightable = [...malwares, ...intrusionSets, ...indicators];
  const whereSighted = [...locations];
  for (let i = 0; i < UNIT_COUNTS.sightings * SCALE; i += 1) {
    const sighting: StixObject = {
      type: 'sighting',
      spec_version: '2.1',
      id: buildStixId('sighting'),
      created: FIXED_DATE,
      modified: FIXED_DATE,
      sighting_of_ref: sightable[randomInt(sightable.length)].id,
      where_sighted_refs: [whereSighted[randomInt(whereSighted.length)].id],
      first_seen: FIXED_DATE,
      last_seen: FIXED_DATE,
      count: 1 + randomInt(10),
      x_opencti_negative: i % 10 === 0,
    };
    objects.push(sighting);
    referenceable.push(sighting.id);
  }

  // Reports reference 20 to 200 objects, one in ten talks about machine learning.
  const reportCount = UNIT_COUNTS.reports * SCALE;
  for (let i = 0; i < reportCount; i += 1) {
    const refCount = MIN_REPORT_REFS + randomInt(MAX_REPORT_REFS - MIN_REPORT_REFS + 1);
    objects.push({
      ...buildBase('report', `${NAME_PREFIX}Report-${num(i)}`),
      report_types: ['threat-report'],
      published: FIXED_DATE,
      x_opencti_content: i % 10 === 0
        ? 'Synthetic report about machine learning assisted intrusions.'
        : 'Synthetic report of the PIR benchmark dataset.',
      object_refs: pickDistinct(referenceable, refCount),
    });
  }

  // One report with a very large number of references (a container with more candidates than one query holds).
  objects.push({
    ...buildBase('report', `${NAME_PREFIX}Report-big`),
    report_types: ['threat-report'],
    published: FIXED_DATE,
    object_refs: pickDistinct(referenceable, BIG_REPORT_REFS),
  });

  return objects;
};

/**
 * Generate the bundle and write it in tests/data.
 */
const scriptPirGenerateDataset = () => {
  if (!Number.isInteger(SCALE) || SCALE < 1 || !Number.isInteger(SEED)) {
    throw new Error(`Invalid arguments: --scale=${SCALE} must be an integer >= 1 and --seed=${SEED} an integer`);
  }
  const objects = generate();
  const bundle = {
    type: 'bundle',
    id: buildStixId('bundle'),
    objects,
  };
  const outputPath = path.resolve('tests', 'data', `pir-bench-${SCALE}.json`);
  fs.writeFileSync(outputPath, JSON.stringify(bundle));
  const countsByType: Record<string, number> = {};
  objects.forEach((object) => {
    countsByType[object.type] = (countsByType[object.type] ?? 0) + 1;
  });
  // eslint-disable-next-line no-console
  console.log(`[PIR-BENCH] ${objects.length} objects written to ${outputPath} (scale ${SCALE}, seed ${SEED})`, countsByType);
};

scriptPirGenerateDataset();
