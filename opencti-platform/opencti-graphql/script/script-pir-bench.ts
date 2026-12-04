import '../src/modules/index';
import cacheManager from '../src/manager/cacheManager';
import { searchEngineInit } from '../src/database/engine';
import { redisInit } from '../src/database/redis';
import { rabbitMQInit } from '../src/database/rabbitmq';
import { getConnectorQueueSize } from '../src/modules/connector/connector-rabbitmq';
import { executionContext, MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_VIEW, SYSTEM_USER } from '../src/utils/access';
import { logApp } from '../src/config/conf';
import * as R from 'ramda';
import { fullEntitiesList, fullRelationsList } from '../src/database/middleware-loader';
import { deletePir, pirAdd, requestPirRescan } from '../src/modules/pir/pir-domain';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR } from '../src/modules/pir/pir-types';
import { fetchStreamInfo } from '../src/database/stream/stream-handler';
import { validatePirCriteria } from '../src/modules/pir/pir-validation';
import { type FilterGroup, FilterMode, FilterOperator, type PirCriterionInput, PirRuleKind, PirSubjectSide } from '../src/generated/graphql';
import type { AuthContext } from '../src/types/user';
import type { BasicStoreEntity } from '../src/types/store';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_IDENTITY_SECTOR,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
} from '../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR } from '../src/schema/general';
import { ENTITY_TYPE_VULNERABILITY } from '../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../src/modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../src/modules/case/case-incident/case-incident-types';
import { ENTITY_TYPE_KILL_CHAIN_PHASE, ENTITY_TYPE_LABEL } from '../src/schema/stixMetaObject';
import { STIX_SIGHTING_RELATIONSHIP } from '../src/schema/stixSightingRelationship';
import { ENTITY_SOFTWARE } from '../src/schema/stixCyberObservable';
import { ENTITY_TYPE_INDICATOR } from '../src/modules/indicator/indicator-types';
import { parsePir } from '../src/modules/pir/pir-utils';
import { parsePirRescanState } from '../src/modules/pir/rescan/pir-rescan-state';
import type { PirRescanState } from '../src/modules/pir/rescan/pir-rescan-types';
import { evaluatePirSubjects } from '../src/modules/pir/engine/pir-engine';
import { newPirEngineMetrics } from '../src/modules/pir/engine/pir-engine-metrics';
import { PIR_ENGINE_IDS_CHUNK } from '../src/modules/pir/engine/pir-engine-evaluate';
import { RELATION_IN_PIR } from '../src/schema/internalRelationship';
import type { BasicStoreRelation } from '../src/types/store';

// Creates the PIRs of the POC bench on a running platform: one PIR per example E1 to E10 of the criteria
// design (thoughts/shared/brainstorms/pir-criteria-filter-groups, section 3.4), with filters adapted to the
// synthetic dataset, and PIRB-large, a PIR of 50 criteria.
//
// Usage, from opencti-platform/opencti-graphql, once the dataset is imported (see script-pir-generate-dataset.ts):
//   APP__CHILD_LOCKING_PROCESS__ENABLED=false yarn script:exec script-pir-bench --rescan-days=1 --replace --watch
// or, built: node builder/builder.ts --script script/script-pir-bench.ts, then
//   APP__CHILD_LOCKING_PROCESS__ENABLED=false node build/script-pir-bench.mjs <options>
// APP__CHILD_LOCKING_PROCESS__ENABLED=false lets the script lock without the lock subprocess of the platform server;
// set it whenever the script writes (everything but --dry-run, --sweep and --watch-only).
//
// Options:
//   --rescan-days=<n>    The period of the creation scan of each PIR, in days (its start date is the creation time minus
//                        n days), default 1. 0 creates the PIR without a creation scan. With --watch, the script also
//                        waits for the creation scans and prints their table (see --rescan).
//   --dry-run            Build and validate the criteria with fake ids, create nothing.
//   --only=<names>       Create only these PIRs, comma separated: E1...E10, large (PIRB- prefix optional).
//   --replace            Delete every existing PIRB-* PIR first. Without it, a PIR whose name exists is not created
//                        again (no duplicate): the existing one is kept and reported.
//   --watch              After the creation, poll the PIRs and report the wall-clock lag of each one: the time from
//                        its creation to its cursor reaching the end of the stream (taken after the creation).
//   --watch-only         Watch the existing PIRB-* PIRs (or --only ones) against the current end of the stream,
//                        create nothing.
//   --sweep              Sweep the existing PIRB-* PIRs (or --only ones), create nothing: list every entity of the
//                        subject types of each PIR and evaluate all its criteria on them, by chunks of 1000, as a
//                        rescan sweeping every subject would (approach B of the rescan design). Only reads, flags
//                        nothing. Prints the time and the engine metrics per PIR, and compares the matched entities
//                        with those the live path flagged.
//   --rescan             Request a rescan of the existing PIRB-* PIRs (or --only ones), create nothing, then poll them
//                        until each scan is completed, failed or cancelled, and print one row per PIR: status, counters
//                        (expected, processed, flagged, decisions, published, unchanged, out_of_period), waitMs (started_at -
//                        requested_at), scanMs (ended_at - started_at) and drainMs (from ended_at to the moment the queue
//                        of the PIR was seen empty: the time the worker took to apply the flags). The script waits for
//                        the queues to drain before it ends, so that the next run starts from an idle platform. A PIR
//                        whose scan is pending or running is refused and skipped. The scans run inside the platform server, in its pirRescanManager: the dev platform
//                        must be running this branch, the script only requests and watches.
//   --since-days=<n>     With --rescan, the period of the rescan: the entities with evidence updated in the last n days.
//                        Without it, the rescan has no period (full rescan).
//   --poll-seconds=<n>   Polling interval of --watch and --rescan, default 5.
//   --watch-minutes=<n>  How long --watch and --rescan wait for the PIRs to catch up or the scans to end, default 120.
//
// The PIRs are created as the system user, with the admin of the platform as administrator.
// At the end the script prints the ids of the PIRs and two jq commands summing the pir_poc_metrics of the
// platform log per PIR: the '[PIR-POC] batch' lines (live path) and the '[PIR-POC] rescan page' lines (scans).
// The commands only sum the log lines written since the start of the script (--arg since): the measured runs reuse
// the same PIR ids, the logs of the previous runs must not be added to the current one.
//
// Units of the columns:
// - processed counts the entities listed, per step: an entity listed by an entity step and by the sweep counts twice;
// - flagged, unchanged and out_of_period count entity x criterion pairs;
// - decisions counts the decisions pushed to the queue (an entity matching k steps gets k decisions), published the
//   messages they were grouped in (up to the decisions batch size of decisions each);
// - expected can exceed processed: its count ignores the regardingOf post-filtering of the listing;
// - drainMs is the worker apply time (the queue size is read through the 15 seconds cache of the queue metrics, so
//   it is an upper bound, at that resolution);
// - the Elasticsearch figures of a run include the state saves of the scan itself (internal-objects index).
//
// Run guidance (see RUN_GUIDANCE, printed at the end):
// - one worker, so that the decisions of the PIRs are applied in a comparable way;
// - per-PIR passes, with pir_manager:max_concurrency=1 (or one PIR at a time: --only=<name> --replace), then one
//   pass with all the PIRs at the default concurrency;
// - totalMs includes the publishing of the decisions to the queue of the PIR, not only the engine;
// - elasticQueries counts logical list calls, not Elasticsearch requests (a list call pages internally);
// - the scans (creation scans, --rescan) need the platform server running this branch with its pirRescanManager.

const ADMIN_ID = '88ec0c6a-13ce-5e39-b486-354fe4a7084f';
const NAME_PREFIX = 'PIRB-';
const LABEL = 'pirb-x';
const LARGE_PIR_ROUNDS = 5;
const PRODUCTS = ['chrome', 'openssl', 'firefox', 'nginx', 'edge', 'httpd'];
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
const MALWARE_TYPES = ['spyware', 'trojan', 'ransomware', 'backdoor', 'keylogger'];

const RUN_GUIDANCE = [
  '[PIR-BENCH] Run guidance:',
  '  - one worker (a single opencti-worker) consuming the PIR queues;',
  '  - per-PIR passes: pir_manager:max_concurrency=1 with all the PIRs, or one PIR at a time with --only=<name> --replace;',
  '  - then one pass with all the PIRs at the default pir_manager:max_concurrency;',
  '  - totalMs includes the publishing of the decisions to the queue of the PIR (not only the engine time);',
  '  - elasticQueries counts logical list calls (fullEntitiesList, fullRelationsList, internalFindByIds page internally),',
  '    not Elasticsearch requests;',
  '  - elementsPerSecond is computed on the batch elements the engine kept, events is the raw stream events read;',
  '  - the failed batches (failed: true) are counted apart, their metrics are not summed;',
  '  - the wall-clock lag (--watch) is the time from the PIR creation to its cursor reaching the end of the stream;',
  '  - the scans (creation scans with --watch, and --rescan) run inside the platform server, in its pirRescanManager:',
  '    the dev platform must be running this branch, the script only requests and watches them;',
  '  - waitMs is the time a scan waited for the manager (started_at - requested_at), scanMs its run (ended_at - started_at);',
  '  - run the script that writes with APP__CHILD_LOCKING_PROCESS__ENABLED=false (locks without the server lock subprocess);',
  '  - the scan metrics are the "[PIR-POC] rescan page" lines of the platform log, summed by the second jq command;',
  '  - the jq commands only sum the log lines written since the start of this script (--arg since), the runs reuse the PIR ids;',
  '  - units: processed counts the listed entities per step (an entity listed by an entity step and by the sweep counts twice);',
  '    flagged, unchanged and out_of_period count entity x criterion pairs; decisions counts the decisions pushed',
  '    (an entity matching k steps gets k decisions) and published the messages they were grouped in;',
  '    expected can exceed processed (its count ignores the regardingOf post-filtering);',
  '  - drainMs is the worker apply time: from the end of the scan to the moment the queue of the PIR was seen empty',
  '    (an upper bound, the queue size comes from a 15 second cache); the script waits for it before it ends;',
  '  - the Elasticsearch figures of a run include the state saves of the scan itself (internal-objects index).',
].join('\n');

// Start of this run (ISO date): the jq commands ignore the log lines written before it.
const RUN_STARTED_AT = new Date().toISOString();

// The queue metrics are cached 15 seconds: a size read earlier than this after the end of a scan may predate its flags.
const QUEUE_METRICS_TTL_MS = 15 * 1000;

// The metrics fields summed by the jq command, see src/modules/pir/engine/pir-engine-metrics.ts.
const SUMMED_METRICS = [
  'events',
  'elements',
  'candidates',
  'criteriaRechecked',
  'rulesFromCandidate',
  'rulesFromPayload',
  'rulesFromElastic',
  'payloadDecidedNo',
  'retriedRuleEvaluations',
  'elasticQueries',
  'elasticMs',
  'd24Lookups',
  'otherEndExpansions',
  'secondStepTriggers',
  'secondStepExpansions',
  'candidateErrors',
  'flags',
  'unflags',
  'unchanged',
  'totalMs',
];

// The ids of the dataset entities the PIRs refer to.
interface BenchIds {
  financial: string;
  banking: string;
  france: string;
  spain: string;
  // Intrusion sets and threat actors, the first ones of each kind.
  intrusionSets: string[];
  threatActors: string[];
  attackPatterns: string[];
  softwares: string[];
  label: string;
  // Kill chain phase ids by tactic name.
  phases: Record<string, string>;
}

interface BenchPir {
  name: string;
  criteria: PirCriterionInput[];
}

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
 * Build a filter.
 *
 * @param key The key of the filter.
 * @param values The values of the filter.
 * @param operator The operator, eq by default.
 * @returns The filter.
 */
const buildFilter = (key: string, values: unknown[], operator: FilterOperator = FilterOperator.Eq) => ({
  key: [key],
  values: values as string[],
  operator,
  mode: FilterMode.Or,
});

/**
 * Build a filter group.
 *
 * @param filters The filters of the group.
 * @param mode How the filters and groups combine, and by default.
 * @param filterGroups The nested groups.
 * @returns The filter group.
 */
const buildGroup = (
  filters: ReturnType<typeof buildFilter>[],
  mode: FilterMode = FilterMode.And,
  filterGroups: FilterGroup[] = [],
): FilterGroup => ({
  mode,
  filters,
  filterGroups,
});

/**
 * Build a regardingOf filter on a relationship type and a related entity.
 *
 * @param relationshipType The relationship type.
 * @param entityId The id of the related entity.
 * @param operator eq to require the relationship, not_eq to require its absence.
 * @returns The filter.
 */
const buildRegardingOf = (relationshipType: string, entityId: string, operator: FilterOperator = FilterOperator.Eq) => buildFilter(
  'regardingOf',
  [
    {
      key: 'relationship_type',
      values: [relationshipType],
    },
    {
      key: 'id',
      values: [entityId],
    },
  ],
  operator,
);

/**
 * Build a relationship rule.
 *
 * @param side The side of the relationship where the subject sits.
 * @param filters The filter group of the rule.
 * @returns The rule input.
 */
const relationshipRule = (side: PirSubjectSide, filters: FilterGroup) => ({
  kind: PirRuleKind.Relationship,
  subject_side: side,
  filters,
});

/**
 * Build an entity rule.
 *
 * @param filters The filter group of the rule.
 * @returns The rule input.
 */
const entityRule = (filters: FilterGroup) => ({
  kind: PirRuleKind.Entity,
  filters,
});

/**
 * Build a container rule.
 *
 * @param filters The filter group describing the container.
 * @returns The rule input.
 */
const containerRule = (filters: FilterGroup) => ({
  kind: PirRuleKind.Container,
  filters,
});

/**
 * Build a criterion of weight 1.
 *
 * @param subjectTypes The types of entities the criterion can flag.
 * @param mode How the rules combine.
 * @param rules The rules of the criterion.
 * @returns The criterion input.
 */
const buildCriterion = (subjectTypes: string[], mode: FilterMode, rules: PirCriterionInput['rules']): PirCriterionInput => ({
  weight: 1,
  subject_types: subjectTypes,
  mode,
  rules,
});

/**
 * Build the rule "the subject has a relationship of a type, with extra filters on the relationship".
 *
 * @param side The side of the subject.
 * @param relationshipType The relationship type.
 * @param extraFilters The other filters of the group (toId, fromId, toTypes, dynamicFrom, dynamicTo...).
 * @returns The relationship rule.
 */
const relationshipOfType = (side: PirSubjectSide, relationshipType: string, extraFilters: ReturnType<typeof buildFilter>[] = []) => relationshipRule(
  side,
  buildGroup([
    buildFilter('entity_type', [relationshipType]),
    ...extraFilters,
  ]),
);

/**
 * Build the entity rule "the subject is one of these entities", answered from the candidate id alone.
 *
 * @param ids The ids of the entities.
 * @returns The entity rule.
 */
const isOneOf = (ids: string[]) => entityRule(buildGroup([buildFilter('ids', ids)]));

/**
 * Build the group "primary or secondary motivation is personal-gain".
 *
 * @returns The filter group.
 */
const financiallyMotivated = () => buildGroup(
  [
    buildFilter('primary_motivation', ['personal-gain']),
    buildFilter('secondary_motivations', ['personal-gain']),
  ],
  FilterMode.Or,
);

/**
 * Build the group "an attack pattern in these kill chain phases", read through dynamicTo (D24).
 *
 * @param phaseIds The ids of the kill chain phases.
 * @returns The filter group.
 */
const attackPatternInPhases = (phaseIds: string[]) => buildGroup([
  buildFilter('entity_type', [ENTITY_TYPE_ATTACK_PATTERN]),
  buildFilter('killChainPhases', phaseIds),
]);

/**
 * Build the group "a software of these products", read through dynamicFrom (D24).
 *
 * @param products The products.
 * @returns The filter group.
 */
const softwareOfProducts = (products: string[]) => buildGroup([
  buildFilter('entity_type', [ENTITY_SOFTWARE]),
  buildFilter('x_opencti_product', products),
]);

/**
 * Build the PIR of example E1: threats targeting the financial sector, France or Spain.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE1 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E1`,
  criteria: [
    buildCriterion(
      [ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR, ENTITY_TYPE_MALWARE],
      FilterMode.And,
      [relationshipOfType(PirSubjectSide.From, 'targets', [buildFilter('toId', [ids.financial, ids.france, ids.spain])])],
    ),
  ],
});

/**
 * Build the PIR of example E2: five kinds of activity around two actors.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE2 = (ids: BenchIds): BenchPir => {
  const actors = [ids.intrusionSets[0], ids.threatActors[0]];
  const subjectTypes = [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR];

  return {
    name: `${NAME_PREFIX}E2`,
    criteria: [
      // A report mentions them.
      buildCriterion(subjectTypes, FilterMode.And, [
        isOneOf(actors),
        containerRule(buildGroup([buildFilter('entity_type', [ENTITY_TYPE_CONTAINER_REPORT])])),
      ]),
      // They target something.
      buildCriterion(subjectTypes, FilterMode.And, [
        isOneOf(actors),
        relationshipOfType(PirSubjectSide.From, 'targets'),
      ]),
      // They use malware, tools or attack patterns.
      buildCriterion(subjectTypes, FilterMode.And, [
        isOneOf(actors),
        relationshipOfType(PirSubjectSide.From, 'uses', [buildFilter('toTypes', [ENTITY_TYPE_MALWARE, 'Tool', ENTITY_TYPE_ATTACK_PATTERN])]),
      ]),
      // Indicators link to them.
      buildCriterion(subjectTypes, FilterMode.And, [
        isOneOf(actors),
        relationshipOfType(PirSubjectSide.To, 'indicates', [buildFilter('fromTypes', [ENTITY_TYPE_INDICATOR])]),
      ]),
      // Sightings link to them.
      buildCriterion(subjectTypes, FilterMode.And, [
        isOneOf(actors),
        relationshipOfType(PirSubjectSide.From, STIX_SIGHTING_RELATIONSHIP),
      ]),
    ],
  };
};

/**
 * Build the PIR of example E3: trojan or spyware malware that targets financial services or uses early tactics.
 * The dataset has no banker type: spyware and trojan stand for the types of the example.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE3 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E3`,
  criteria: [
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      entityRule(buildGroup([buildFilter('malware_types', ['spyware', 'trojan'])])),
      relationshipRule(PirSubjectSide.From, buildGroup(
        [],
        FilterMode.Or,
        [
          buildGroup([
            buildFilter('entity_type', ['targets']),
            buildFilter('toId', [ids.financial]),
          ]),
          buildGroup([
            buildFilter('entity_type', ['uses']),
            buildFilter('toId', ids.attackPatterns.slice(0, 3)),
          ]),
        ],
      )),
    ]),
  ],
});

/**
 * Build the PIR of example E4: vulnerabilities of given software, by id and by product (D24).
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE4 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E4`,
  criteria: [
    buildCriterion([ENTITY_TYPE_VULNERABILITY], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'has', [buildFilter('fromId', ids.softwares.slice(0, 2))]),
    ]),
    buildCriterion([ENTITY_TYPE_VULNERABILITY], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'has', [buildFilter('dynamicFrom', [softwareOfProducts(PRODUCTS.slice(0, 2))])]),
    ]),
  ],
});

/**
 * Build the PIR of example E5: indicators of our domains found in a report or a data leak, or sighted.
 * The dataset has no account or email observable: the indicators, named like an email, stand for them.
 *
 * @returns The PIR.
 */
const buildE5 = (): BenchPir => {
  const inOurDomains = entityRule(buildGroup([
    buildFilter('entity_type', [ENTITY_TYPE_INDICATOR]),
    buildFilter('name', ['@acme.com', '@acme.fr'], FilterOperator.EndsWith),
  ]));

  return {
    name: `${NAME_PREFIX}E5`,
    criteria: [
      buildCriterion([ENTITY_TYPE_INDICATOR], FilterMode.And, [
        inOurDomains,
        containerRule(buildGroup(
          [buildFilter('entity_type', [ENTITY_TYPE_CONTAINER_REPORT])],
          FilterMode.Or,
          [
            buildGroup([
              buildFilter('entity_type', [ENTITY_TYPE_CONTAINER_CASE_INCIDENT]),
              buildFilter('response_types', ['data-leak']),
            ]),
          ],
        )),
      ]),
      buildCriterion([ENTITY_TYPE_INDICATOR], FilterMode.And, [
        inOurDomains,
        relationshipOfType(PirSubjectSide.From, STIX_SIGHTING_RELATIONSHIP),
      ]),
    ],
  };
};

/**
 * Build the PIR of example E6: financially motivated actors and campaigns that target a country or the financial sector.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE6 = (ids: BenchIds): BenchPir => {
  const targetsSpainOrFinance = relationshipOfType(PirSubjectSide.From, 'targets', [buildFilter('toId', [ids.spain, ids.financial])]);

  return {
    name: `${NAME_PREFIX}E6`,
    criteria: [
      buildCriterion(
        [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, ENTITY_TYPE_INTRUSION_SET],
        FilterMode.And,
        [
          entityRule(financiallyMotivated()),
          targetsSpainOrFinance,
        ],
      ),
      // A campaign has no motivation: it comes from the actor it is attributed to (D24).
      buildCriterion([ENTITY_TYPE_CAMPAIGN], FilterMode.And, [
        relationshipOfType(PirSubjectSide.From, 'attributed-to', [buildFilter('dynamicTo', [financiallyMotivated()])]),
        targetsSpainOrFinance,
      ]),
    ],
  };
};

/**
 * Build the PIR of example E7: entities labelled pirb-x or about machine learning, and reports whose content is.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE7 = (ids: BenchIds): BenchPir => {
  const terms = ['"machine learning"', '"artificial intelligence"', 'llm', 'deepfake'];

  return {
    name: `${NAME_PREFIX}E7`,
    criteria: [
      buildCriterion(['Stix-Domain-Object'], FilterMode.And, [
        entityRule(buildGroup(
          [
            buildFilter('objectLabel', [ids.label]),
            buildFilter('description', terms, FilterOperator.Search),
          ],
          FilterMode.Or,
          [
            buildGroup([
              buildFilter('entity_type', [ENTITY_TYPE_CONTAINER_REPORT]),
              buildFilter('content', terms, FilterOperator.Search),
            ]),
          ],
        )),
      ]),
    ],
  };
};

/**
 * Build the PIR of example E8: malware used by the priority actors.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE8 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E8`,
  criteria: [
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'uses', [buildFilter('fromId', [ids.intrusionSets[0], ids.threatActors[0]])]),
    ]),
  ],
});

/**
 * Build the PIR of example E9: spyware, or malware using an attack pattern of the collection, credential
 * access or discovery tactics (D24).
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE9 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E9`,
  criteria: [
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.Or, [
      entityRule(buildGroup([buildFilter('malware_types', ['spyware', 'keylogger'])])),
      relationshipOfType(PirSubjectSide.From, 'uses', [
        buildFilter('dynamicTo', [attackPatternInPhases(['collection', 'credential-access', 'discovery'].map((tactic) => ids.phases[tactic]))]),
      ]),
    ]),
  ],
});

/**
 * Build the PIR of example E10: vulnerabilities targeted by a threat actor that targets France. The actor is read
 * through dynamicFrom, and the relationship of the actor to France through a regardingOf inside it: the engine
 * follows that second step, a new or deleted "targets France" re-checks the vulnerabilities of the actor.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildE10 = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}E10`,
  criteria: [
    buildCriterion([ENTITY_TYPE_VULNERABILITY], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'targets', [
        buildFilter('dynamicFrom', [
          buildGroup([
            buildFilter('entity_type', [ENTITY_TYPE_THREAT_ACTOR_GROUP]),
            buildRegardingOf('targets', ids.france),
          ]),
        ]),
      ]),
    ]),
  ],
});

/**
 * Pick values in a list from an offset, wrapping around.
 *
 * @param list The list.
 * @param offset The first index.
 * @param count The number of values.
 * @returns The values.
 */
const rotate = <T>(list: T[], offset: number, count: number): T[] => {
  return Array.from({ length: count }, (_, i) => list[(offset + i) % list.length]);
};

/**
 * Build the 10 criteria of one round of the large PIR, each round varies the ids, types and products.
 * The 10 criteria cover the three kinds of rules, both modes, D24 lookups (dynamicFrom, dynamicTo)
 * and regardingOf rules.
 *
 * @param ids The ids of the dataset entities.
 * @param round The round, from 0.
 * @returns The criteria of the round.
 */
const buildLargeRound = (ids: BenchIds, round: number): PirCriterionInput[] => {
  const actors = [...ids.intrusionSets, ...ids.threatActors];
  const places = [ids.financial, ids.banking, ids.france, ids.spain];
  const phaseIds = TACTICS.map((tactic) => ids.phases[tactic]);
  const type = MALWARE_TYPES[round % MALWARE_TYPES.length];
  const actorsOfRound = rotate(actors, round * 2, 3);
  const threatTypes = [ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR, ENTITY_TYPE_MALWARE];

  return [
    // 1. Targets one of two places.
    buildCriterion(threatTypes, FilterMode.And, [
      relationshipOfType(PirSubjectSide.From, 'targets', [buildFilter('toId', rotate(places, round, 2))]),
    ]),
    // 2. Malware used by three actors.
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'uses', [buildFilter('fromId', actorsOfRound)]),
    ]),
    // 3. Malware of a type that targets a place (entity rule needing Elasticsearch, then a payload rule).
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      entityRule(buildGroup([buildFilter('malware_types', [type])])),
      relationshipOfType(PirSubjectSide.From, 'targets', [buildFilter('toId', [places[round % places.length]])]),
    ]),
    // 4. D24: malware of a type, or that uses an attack pattern of three tactics.
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.Or, [
      entityRule(buildGroup([buildFilter('malware_types', [type])])),
      relationshipOfType(PirSubjectSide.From, 'uses', [buildFilter('dynamicTo', [attackPatternInPhases(rotate(phaseIds, round * 2, 3))])]),
    ]),
    // 5. D24: vulnerabilities of software of two products.
    buildCriterion([ENTITY_TYPE_VULNERABILITY], FilterMode.And, [
      relationshipOfType(PirSubjectSide.To, 'has', [buildFilter('dynamicFrom', [softwareOfProducts(rotate(PRODUCTS, round, 2))])]),
    ]),
    // 6. Container rule: an actor of the round mentioned in a report.
    buildCriterion([ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR], FilterMode.And, [
      isOneOf(actorsOfRound),
      containerRule(buildGroup([
        buildFilter('entity_type', [ENTITY_TYPE_CONTAINER_REPORT]),
        buildFilter('objects', actorsOfRound),
      ])),
    ]),
    // 7. regardingOf: malware used by an actor.
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.And, [
      entityRule(buildGroup([buildRegardingOf('uses', actors[(round * 3) % actors.length])])),
    ]),
    // 8. regardingOf absence, or a sighting: malware not used by an actor, or sighted.
    buildCriterion([ENTITY_TYPE_MALWARE], FilterMode.Or, [
      entityRule(buildGroup([buildRegardingOf('uses', actors[(round * 3 + 1) % actors.length], FilterOperator.NotEq)])),
      relationshipOfType(PirSubjectSide.From, STIX_SIGHTING_RELATIONSHIP),
    ]),
    // 9. Sightings of malware or intrusion sets.
    buildCriterion([ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET], FilterMode.And, [
      relationshipOfType(PirSubjectSide.From, STIX_SIGHTING_RELATIONSHIP),
    ]),
    // 10. D24: campaigns attributed to a financially motivated actor and targeting a place.
    buildCriterion([ENTITY_TYPE_CAMPAIGN], FilterMode.And, [
      relationshipOfType(PirSubjectSide.From, 'attributed-to', [buildFilter('dynamicTo', [financiallyMotivated()])]),
      relationshipOfType(PirSubjectSide.From, 'targets', [buildFilter('toId', [places[(round + 1) % places.length]])]),
    ]),
  ];
};

/**
 * Build the large PIR: 50 criteria, 5 rounds of the 10 templates of buildLargeRound.
 *
 * @param ids The ids of the dataset entities.
 * @returns The PIR.
 */
const buildLarge = (ids: BenchIds): BenchPir => ({
  name: `${NAME_PREFIX}large`,
  criteria: Array.from({ length: LARGE_PIR_ROUNDS }, (_, round) => buildLargeRound(ids, round)).flat(),
});

/**
 * Find the ids of entities by name, throws if one is missing (the dataset is not imported yet).
 *
 * @param context The execution context.
 * @param types The types to search in.
 * @param names The exact names.
 * @returns The internal id of each name.
 */
const resolveByNames = async (context: AuthContext, types: string[], names: string[]): Promise<Record<string, string>> => {
  const entities = await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, types, { filters: buildGroup([buildFilter('name', names)]) });
  const byName = Object.fromEntries(entities.map((entity) => [entity.name as string, entity.internal_id]));
  const missing = names.filter((name) => !byName[name]);
  if (missing.length > 0) {
    throw new Error(`Entities not found, import the dataset first (script-insert-dataset --datasets=pir-bench-<scale>): ${missing.join(', ')}`);
  }

  return byName;
};

/**
 * List the names of numbered entities: PIRB-<kind>-0001, PIRB-<kind>-0002...
 *
 * @param kind The kind in the names.
 * @param count The number of names.
 * @returns The names.
 */
const numberedNames = (kind: string, count: number): string[] => {
  return Array.from({ length: count }, (_, i) => `${NAME_PREFIX}${kind}-${String(i + 1).padStart(4, '0')}`);
};

/**
 * Resolve the dataset entities the PIRs refer to, by name.
 *
 * @param context The execution context.
 * @returns The ids.
 */
const resolveIds = async (context: AuthContext): Promise<BenchIds> => {
  const place = await resolveByNames(context, [ENTITY_TYPE_IDENTITY_SECTOR], [`${NAME_PREFIX}Financial Services`, `${NAME_PREFIX}Banking`]);
  const countries = await resolveByNames(context, [ENTITY_TYPE_LOCATION_COUNTRY], [`${NAME_PREFIX}France`, `${NAME_PREFIX}Spain`]);
  const intrusionSetNames = numberedNames('IntrusionSet', 6);
  const intrusionSets = await resolveByNames(context, [ENTITY_TYPE_INTRUSION_SET], intrusionSetNames);
  const threatActorNames = numberedNames('ThreatActor', 6);
  const threatActors = await resolveByNames(context, [ENTITY_TYPE_THREAT_ACTOR], threatActorNames);
  const attackPatternNames = numberedNames('AttackPattern', 5);
  const attackPatterns = await resolveByNames(context, [ENTITY_TYPE_ATTACK_PATTERN], attackPatternNames);
  const softwareNames = numberedNames('Software', 6);
  const softwares = await resolveByNames(context, [ENTITY_SOFTWARE], softwareNames);
  const labels = await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, [ENTITY_TYPE_LABEL], { filters: buildGroup([buildFilter('value', [LABEL])]) });
  if (labels.length === 0) {
    throw new Error(`Label ${LABEL} not found, import the dataset first`);
  }
  const phaseEntities = await fullEntitiesList<BasicStoreEntity>(
    context,
    SYSTEM_USER,
    [ENTITY_TYPE_KILL_CHAIN_PHASE],
    {
      filters: buildGroup([
        buildFilter('kill_chain_name', ['mitre-attack']),
        buildFilter('phase_name', TACTICS),
      ]),
    },
  );
  const phases = Object.fromEntries(phaseEntities.map((phase) => [phase.phase_name as string, phase.internal_id]));
  const missingPhases = TACTICS.filter((tactic) => !phases[tactic]);
  if (missingPhases.length > 0) {
    throw new Error(`Kill chain phases not found, import the dataset first: ${missingPhases.join(', ')}`);
  }

  return {
    financial: place[`${NAME_PREFIX}Financial Services`],
    banking: place[`${NAME_PREFIX}Banking`],
    france: countries[`${NAME_PREFIX}France`],
    spain: countries[`${NAME_PREFIX}Spain`],
    intrusionSets: intrusionSetNames.map((name) => intrusionSets[name]),
    threatActors: threatActorNames.map((name) => threatActors[name]),
    attackPatterns: attackPatternNames.map((name) => attackPatterns[name]),
    softwares: softwareNames.map((name) => softwares[name]),
    label: labels[0].internal_id,
    phases,
  };
};

/**
 * Build fake ids for the dry run, so that the criteria can be validated without a database.
 *
 * @returns Ids of the form dry-<kind>-<n>.
 */
const buildFakeIds = (): BenchIds => ({
  financial: 'dry-financial',
  banking: 'dry-banking',
  france: 'dry-france',
  spain: 'dry-spain',
  intrusionSets: numberedNames('IntrusionSet', 6).map((name) => `dry-${name}`),
  threatActors: numberedNames('ThreatActor', 6).map((name) => `dry-${name}`),
  attackPatterns: numberedNames('AttackPattern', 5).map((name) => `dry-${name}`),
  softwares: numberedNames('Software', 6).map((name) => `dry-${name}`),
  label: 'dry-label',
  phases: Object.fromEntries(TACTICS.map((tactic) => [tactic, `dry-${tactic}`])),
});

/**
 * Build the jq command summing the metrics of the PIRs from the platform log.
 *
 * @param pirIds The ids of the created PIRs.
 * @param marker The message of the log lines to sum: '[PIR-POC] batch' (live path) or '[PIR-POC] rescan page' (scans).
 * @param since The ISO date from which the log lines are summed (the runs reuse the PIR ids).
 * @returns The command line.
 */
const buildJqCommand = (pirIds: string[], marker: string, since: string): string => {
  const sums = SUMMED_METRICS.map((field) => `${field}: (map(.${field} // 0) | add)`).join(', ');
  const program = [
    'map(select(.timestamp >= $since) | .pir_poc_metrics | select(.pirId | IN($ids[])))',
    'group_by(.pirId)',
    // The failed batches are read again on the next run: they are counted apart, their metrics are not summed.
    'map({ pirId: .[0].pirId, failedBatches: (map(select(.failed == true)) | length), ok: map(select(.failed != true)) })',
    `map({ pirId, failedBatches, batches: (.ok | length) } + (.ok | { ${sums} }))`,
    'map(. + { elementsPerSecond: (if .totalMs > 0 then (.elements * 1000 / .totalMs) else null end) })',
  ].join(' | ');

  const pattern = marker.replace('[', '\\[').replace(']', '\\]');

  return `grep -h '${pattern}' logs/opencti.log* | jq -s --arg since '${since}' --argjson ids '${JSON.stringify(pirIds)}' '${program}'`;
};

/**
 * Build the jq commands summing the metrics of the PIRs: the live batches, then the rescan pages.
 *
 * @param pirIds The ids of the PIRs.
 * @param since The ISO date from which the log lines are summed.
 * @returns The two command lines, one per line, each with its label.
 */
const buildJqCommands = (pirIds: string[], since: string): string => [
  `Live batches:\n${buildJqCommand(pirIds, '[PIR-POC] batch', since)}`,
  `Rescan pages:\n${buildJqCommand(pirIds, '[PIR-POC] rescan page', since)}`,
].join('\n');

/**
 * Read a positive integer "--name=value" argument.
 *
 * @param name The name of the argument, without the leading dashes.
 * @param defaultValue The value when the argument is absent.
 * @returns The value of the argument.
 */
const readPositiveIntArg = (name: string, defaultValue: number): number => {
  const value = Number.parseInt(readArg(name, String(defaultValue)), 10);
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`Invalid --${name}, expected an integer > 0`);
  }

  return value;
};

/**
 * Read the PIR names of --only, with the PIRB- prefix, or null when every PIR is wanted.
 *
 * @returns The names, or null.
 */
const readOnlyNames = (): string[] | null => {
  const only = readArg('only', '');
  if (only.length === 0) {
    return null;
  }

  return only
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name.length > 0)
    .map((name) => (name.startsWith(NAME_PREFIX) ? name : `${NAME_PREFIX}${name}`));
};

/**
 * List the existing bench PIRs, those named PIRB-*.
 *
 * @param context The execution context.
 * @returns The bench PIRs, as stored.
 */
const listBenchPirs = async (context: AuthContext): Promise<BasicStoreEntityPir[]> => {
  const pirs = await fullEntitiesList<BasicStoreEntityPir>(context, SYSTEM_USER, [ENTITY_TYPE_PIR]);

  return pirs.filter((pir) => pir.name.startsWith(NAME_PREFIX));
};

/**
 * Compare two stream event ids (<milliseconds>-<sequence>).
 *
 * @param a An event id.
 * @param b Another event id.
 * @returns A negative number if a is before b, 0 if equal, a positive number if after.
 */
const compareEventIds = (a: string, b: string): number => {
  const [aMs, aSeq] = a.split('-').map(Number);
  const [bMs, bSeq] = b.split('-').map(Number);

  return aMs - bMs || aSeq - bSeq;
};

/**
 * Format the timestamp of a stream event id.
 *
 * @param eventId The event id.
 * @returns The ISO date of the event.
 */
const eventIdDate = (eventId: string): string => new Date(Number(eventId.split('-')[0])).toISOString();

/**
 * Wait.
 *
 * @param ms The time to wait, in milliseconds.
 */
const sleep = (ms: number) => new Promise((resolve) => {
  setTimeout(resolve, ms);
});

/**
 * Watch the cursors of PIRs until each one reaches the end of the stream, and print the wall-clock lag of each PIR:
 * the time from its creation to the first poll seeing its cursor at or after the end of the stream (taken when the
 * watch starts). The lag is accurate to the polling interval, and the cursor only moves once the manager has read a
 * whole range of events, so it includes the time the manager waits between its runs.
 *
 * @param context The execution context.
 * @param pirIds The ids of the PIRs to watch.
 */
const watchPirsLag = async (context: AuthContext, pirIds: string[]) => {
  const pollMs = readPositiveIntArg('poll-seconds', 5) * 1000;
  const deadline = Date.now() + readPositiveIntArg('watch-minutes', 120) * 60 * 1000;
  const { lastEventId: streamEnd } = await fetchStreamInfo();
  const caughtUpAt = new Map<string, number>();
  console.log(`[PIR-BENCH] Watching ${pirIds.length} PIRs until their cursor reaches ${streamEnd} (${eventIdDate(streamEnd)})`);

  /**
   * Read the watched PIRs, and record when each one is first seen caught up.
   *
   * @returns The watched PIRs, as stored.
   */
  const poll = async () => {
    const watchedIds = new Set(pirIds);
    const found = (await fullEntitiesList<BasicStoreEntityPir>(context, SYSTEM_USER, [ENTITY_TYPE_PIR]))
      .filter((pir) => watchedIds.has(pir.internal_id));
    const now = Date.now();
    found
      .filter((pir) => !caughtUpAt.has(pir.internal_id) && compareEventIds(pir.lastEventId, streamEnd) >= 0)
      .forEach((pir) => caughtUpAt.set(pir.internal_id, now));

    return found;
  };

  let pirs = await poll();
  while (caughtUpAt.size < pirIds.length && Date.now() < deadline) {
    await sleep(pollMs);
    pirs = await poll();
  }

  const lags = pirs.map((pir) => {
    const reachedAt = caughtUpAt.get(pir.internal_id);
    const createdAt = new Date(pir.created_at).getTime();

    return {
      name: pir.name,
      id: pir.internal_id,
      createdAt: new Date(createdAt).toISOString(),
      cursor: eventIdDate(pir.lastEventId),
      streamEnd: eventIdDate(streamEnd),
      wallLagMs: reachedAt === undefined ? 'not caught up' : reachedAt - createdAt,
    };
  });
  console.table(lags);
};

/**
 * Tell whether a rescan is over.
 *
 * @param state The rescan state of a PIR.
 * @returns True when the scan is completed, failed or cancelled.
 */
const isRescanOver = (state: PirRescanState): boolean => ['completed', 'failed', 'cancelled'].includes(state.status);

/**
 * Compute the time between two ISO dates.
 *
 * @param from The first date, or null.
 * @param to The second date, or null.
 * @returns The milliseconds from the first date to the second one, null when one of them is missing.
 */
const durationMs = (from: string | null, to: string | null): number | null => {
  if (!from || !to) {
    return null;
  }

  return new Date(to).getTime() - new Date(from).getTime();
};

/**
 * Read PIRs fresh from Elasticsearch, not from the cache.
 *
 * @param context The execution context.
 * @param pirIds The ids of the PIRs.
 * @returns The PIRs found, as stored.
 */
const loadPirsFresh = async (context: AuthContext, pirIds: string[]): Promise<BasicStoreEntityPir[]> => {
  const wanted = new Set(pirIds);
  const found = await fullEntitiesList<BasicStoreEntityPir>(context, SYSTEM_USER, [ENTITY_TYPE_PIR]);

  return found.filter((pir) => wanted.has(pir.internal_id));
};

/**
 * Poll the rescan state of PIRs until each scan is completed, failed or cancelled and the queue of its PIR is drained
 * (or --watch-minutes is over), and print one row per PIR: the status, the counters, the time the scan waited for the
 * manager (started_at - requested_at), the time it ran (ended_at - started_at) and the time the worker took to apply
 * its flags (drainMs: from ended_at to the moment the queue of the PIR was seen empty, the queue size being read as
 * Pir.queue_messages does). A scan is completed as soon as it has published, the worker may still have messages to
 * apply: waiting for the queues keeps the next run, and its Elasticsearch measures, from overlapping this one. The
 * queue is read once the 15 seconds cache of the queue metrics cannot hold a size older than the end of the scan.
 * A PIR without a scan is not waited for.
 *
 * @param context The execution context.
 * @param pirIds The ids of the PIRs whose scan is watched.
 */
const watchPirsRescan = async (context: AuthContext, pirIds: string[]) => {
  const pollMs = readPositiveIntArg('poll-seconds', 5) * 1000;
  const deadline = Date.now() + readPositiveIntArg('watch-minutes', 120) * 60 * 1000;
  console.log(`[PIR-BENCH] Watching the rescan of ${pirIds.length} PIRs until each one is over and its queue is drained`);

  // The moment each queue was seen empty after its scan, and the PIRs whose queue size could not be read.
  const drainedAt = new Map<string, number>();
  const drainUnknown = new Set<string>();
  let pirs: BasicStoreEntityPir[] = [];

  /**
   * Reload the PIRs, and read the queue of those whose scan is over and whose queue was not seen empty yet.
   */
  const refresh = async () => {
    pirs = await loadPirsFresh(context, pirIds);
    for (const pir of pirs) {
      const state = parsePirRescanState(pir);
      const isDrainRead = state !== null
        && isRescanOver(state)
        && !drainedAt.has(pir.internal_id)
        && !drainUnknown.has(pir.internal_id);
      const readableAt = (state?.ended_at ? new Date(state.ended_at).getTime() : Date.now()) + QUEUE_METRICS_TTL_MS;
      if (isDrainRead && Date.now() >= readableAt) {
        try {
          if (await getConnectorQueueSize(context, SYSTEM_USER, pir.internal_id) === 0) {
            drainedAt.set(pir.internal_id, Date.now());
          }
        } catch (err) {
          console.warn(`[PIR-BENCH] Queue size of ${pir.name} not available, its drain is not measured: ${err instanceof Error ? err.message : String(err)}`);
          drainUnknown.add(pir.internal_id);
        }
      }
    }
  };

  /**
   * Tell whether a PIR still has to be waited for: its scan is not over, or its queue is not drained.
   *
   * @returns True while a scan is running or a queue is not empty.
   */
  const isWaiting = () => pirs.some((pir) => {
    const state = parsePirRescanState(pir);
    if (state === null) {
      return false;
    }

    return !isRescanOver(state)
      || !(drainedAt.has(pir.internal_id) || drainUnknown.has(pir.internal_id));
  });
  await refresh();
  while (isWaiting() && Date.now() < deadline) {
    await sleep(pollMs);
    await refresh();
  }

  const rows = pirs.map((pir) => {
    const state = parsePirRescanState(pir);
    if (!state) {
      return { name: pir.name, status: 'no scan' };
    }
    const drained = drainedAt.get(pir.internal_id);

    return {
      name: pir.name,
      status: state.status,
      expected: state.expected,
      processed: state.processed,
      flagged: state.flagged,
      decisions: state.decisions,
      published: state.published,
      unchanged: state.unchanged,
      out_of_period: state.out_of_period,
      waitMs: durationMs(state.requested_at, state.started_at),
      scanMs: durationMs(state.started_at, state.ended_at),
      drainMs: drained !== undefined && state.ended_at
        ? drained - new Date(state.ended_at).getTime()
        : null,
      error: state.error,
    };
  });
  console.table(rows);
  console.log(JSON.stringify(rows));
  if (pirs.some((pir) => {
    const state = parsePirRescanState(pir);

    return state !== null && !isRescanOver(state);
  })) {
    console.warn('[PIR-BENCH] Some scans are not over: is the platform running this branch, with its pirRescanManager? See --watch-minutes.');
  } else if (isWaiting()) {
    console.warn('[PIR-BENCH] Some queues are not drained: is a worker consuming them? See --watch-minutes. The next run would overlap this one.');
  }
};

/**
 * Request a rescan of PIRs, then watch them. A PIR whose scan is pending or running refuses the request: it is
 * reported and not watched.
 *
 * @param context The execution context.
 * @param pirs The PIRs to rescan, as stored.
 * @param startDate The start of the period of the rescan (ISO date), null for no period.
 */
const rescanPirs = async (context: AuthContext, pirs: BasicStoreEntityPir[], startDate: string | null) => {
  console.log(`[PIR-BENCH] Requesting the rescan of ${pirs.length} PIRs, period start: ${startDate ?? 'none (full rescan)'}`);
  const requested: BasicStoreEntityPir[] = [];
  for (const pir of pirs) {
    try {
      await requestPirRescan(context, SYSTEM_USER, pir.internal_id, { start_date: startDate, recheck_flagged: false });
      requested.push(pir);
    } catch (err) {
      console.warn(`[PIR-BENCH] Rescan of ${pir.name} refused: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (requested.length === 0) {
    return;
  }
  const requestedIds = requested.map((pir) => pir.internal_id);
  await watchPirsRescan(context, requestedIds);
  console.log(`[PIR-BENCH] Metrics per PIR, from opencti-graphql:\n${buildJqCommands(requestedIds, RUN_STARTED_AT)}\n${RUN_GUIDANCE}`);
};

/**
 * Sweep a PIR: list every entity of the subject types of its criteria, page by page, and evaluate all the criteria
 * on them by chunks of PIR_ENGINE_IDS_CHUNK, without flagging anything. Then compare the matched entities with the
 * entities the live path flagged (in-pir relationships of the PIR).
 *
 * @param context The execution context.
 * @param stored The PIR, as stored.
 * @returns The measures of the sweep.
 */
const sweepPir = async (context: AuthContext, stored: BasicStoreEntityPir) => {
  const pir = parsePir(stored);
  const subjectTypes = R.uniq(pir.pir_criteria.flatMap((criterion) => criterion.subject_types));
  const metrics = newPirEngineMetrics(pir.id);
  const matched = new Set<string>();
  let matches = 0;
  let subjects = 0;
  let chunks = 0;
  let evaluationMs = 0;
  const start = Date.now();

  await fullEntitiesList<BasicStoreEntity>(context, SYSTEM_USER, subjectTypes, {
    baseData: true,
    callback: async (page) => {
      subjects += page.length;
      for (const chunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, page)) {
        const evaluationStart = Date.now();
        const results = await evaluatePirSubjects(
          context,
          pir,
          chunk.map((entity) => ({
            id: entity.internal_id,
            entityType: entity.entity_type,
          })),
          metrics,
        );
        evaluationMs += Date.now() - evaluationStart;
        chunks += 1;
        results.forEach((result) => {
          matches += result.size;
          result.forEach((_, subjectId) => matched.add(subjectId));
        });
      }
    },
  });
  const totalMs = Date.now() - start;

  const inPir = await fullRelationsList<BasicStoreRelation>(context, SYSTEM_USER, RELATION_IN_PIR, {
    toId: pir.id,
    baseData: true,
  });
  const flagged = new Set(inPir.map((relationship) => relationship.fromId));

  return {
    name: stored.name,
    criteria: pir.pir_criteria.length,
    subjects,
    chunks,
    totalMs,
    listMs: totalMs - evaluationMs,
    evaluationMs,
    elasticQueries: metrics.elasticQueries,
    elasticMs: metrics.elasticMs,
    d24Lookups: metrics.d24Lookups,
    criterionChecks: metrics.criteriaRechecked,
    subjectsPerSecond: totalMs > 0 ? Math.round((subjects * 1000) / totalMs) : null,
    matched: matched.size,
    matches,
    liveFlagged: flagged.size,
    sweepOnly: [...matched].filter((id) => !flagged.has(id)).length,
    liveOnly: [...flagged].filter((id) => !matched.has(id)).length,
    candidateErrors: metrics.candidateErrors,
  };
};

/**
 * Sweep PIRs one after the other, and print the measures of each one.
 *
 * @param context The execution context.
 * @param pirs The PIRs, as stored.
 */
const sweepPirs = async (context: AuthContext, pirs: BasicStoreEntityPir[]) => {
  const measures = [];
  for (const pir of pirs) {
    console.log(`[PIR-BENCH] Sweeping ${pir.name}`);
    measures.push(await sweepPir(context, pir));
  }
  console.table(measures);
  console.log(JSON.stringify(measures));
};

/**
 * Create the bench PIRs and print their ids and the jq commands to sum their metrics. With --watch, then report
 * the wall-clock lag of each PIR and the creation scans; with --watch-only, only watch the existing bench PIRs;
 * with --rescan, request a rescan of the existing bench PIRs and watch it.
 */
const scriptPirBench = async () => {
  const rescanDays = Number.parseInt(readArg('rescan-days', '1'), 10);
  const isDryRun = process.argv.includes('--dry-run');
  const isReplace = process.argv.includes('--replace');
  const isWatchOnly = process.argv.includes('--watch-only');
  const isSweep = process.argv.includes('--sweep');
  const isRescan = process.argv.includes('--rescan');
  const isWatch = isWatchOnly || process.argv.includes('--watch');
  const onlyNames = readOnlyNames();
  if (!Number.isInteger(rescanDays) || rescanDays < 0) {
    throw new Error(`Invalid --rescan-days=${rescanDays}, expected an integer >= 0`);
  }
  if (isDryRun && (isReplace || isWatch || isSweep || isRescan)) {
    throw new Error('--replace, --watch, --watch-only, --sweep and --rescan need a running platform, they cannot be used with --dry-run');
  }
  if (isRescan && (isReplace || isSweep || isWatchOnly)) {
    throw new Error('--rescan only requests the rescan of the existing PIRs, it cannot be used with --replace, --sweep or --watch-only');
  }
  if (!isRescan && process.argv.some((arg) => arg.startsWith('--since-days'))) {
    throw new Error('--since-days is the period of --rescan, it cannot be used without it');
  }
  const context = executionContext('pir-bench');

  if (isRescan) {
    const sinceDays = process.argv.some((arg) => arg.startsWith('--since-days')) ? readPositiveIntArg('since-days', 1) : null;
    const startDate = sinceDays === null ? null : new Date(Date.now() - sinceDays * 24 * 60 * 60 * 1000).toISOString();
    const rescanned = (await listBenchPirs(context)).filter((pir) => !onlyNames || onlyNames.includes(pir.name));
    if (rescanned.length === 0) {
      throw new Error('No PIRB-* PIR to rescan (create them first, or check --only)');
    }
    await rescanPirs(context, rescanned, startDate);
    return;
  }

  if (isSweep) {
    const swept = (await listBenchPirs(context)).filter((pir) => !onlyNames || onlyNames.includes(pir.name));
    await sweepPirs(context, swept);
    return;
  }

  if (isWatchOnly) {
    const watched = (await listBenchPirs(context)).filter((pir) => !onlyNames || onlyNames.includes(pir.name));
    await watchPirsLag(context, watched.map((pir) => pir.internal_id));
    console.log(`${buildJqCommands(watched.map((pir) => pir.internal_id), RUN_STARTED_AT)}\n${RUN_GUIDANCE}`);
    return;
  }

  const ids = isDryRun ? buildFakeIds() : await resolveIds(context);
  const allPirs = [
    buildE1(ids),
    buildE2(ids),
    buildE3(ids),
    buildE4(ids),
    buildE5(),
    buildE6(ids),
    buildE7(ids),
    buildE8(ids),
    buildE9(ids),
    buildE10(ids),
    buildLarge(ids),
  ];
  const unknownNames = (onlyNames ?? []).filter((name) => !allPirs.some((pir) => pir.name === name));
  if (unknownNames.length > 0) {
    throw new Error(`Unknown PIRs in --only: ${unknownNames.join(', ')}, expected ${allPirs.map((pir) => pir.name).join(', ')}`);
  }
  const pirs = allPirs.filter((pir) => !onlyNames || onlyNames.includes(pir.name));

  // Existing bench PIRs: deleted with --replace, otherwise kept and not created again (no duplicate).
  const existingPirs = isDryRun ? [] : await listBenchPirs(context);
  if (isReplace) {
    for (const existing of existingPirs) {
      await deletePir(context, SYSTEM_USER, existing.internal_id);
    }
    console.log(`[PIR-BENCH] Deleted ${existingPirs.length} existing PIRB-* PIRs`);
  } else if (existingPirs.length > 0) {
    console.warn(`[PIR-BENCH] ${existingPirs.length} PIRB-* PIRs already exist, those with the same name are not created again `
      + 'and keep their cursor and flags; use --replace to delete them first: '
      + `${existingPirs.map((pir) => pir.name).join(', ')}`);
  }
  const existingByName = new Map((isReplace ? [] : existingPirs).map((pir) => [pir.name, pir]));

  const created: { id: string; name: string; criteria: number; status: string }[] = [];
  for (let i = 0; i < pirs.length; i += 1) {
    const pir = pirs[i];
    const existing = existingByName.get(pir.name);
    if (isDryRun) {
      await validatePirCriteria(context, SYSTEM_USER, pir.criteria);
      created.push({ id: '(dry run)', name: pir.name, criteria: pir.criteria.length, status: 'validated' });
    } else if (existing) {
      created.push({ id: existing.internal_id, name: pir.name, criteria: existing.pir_criteria.length, status: 'existing, not created' });
    } else {
      const stored = await pirAdd(context, SYSTEM_USER, {
        name: pir.name,
        description: 'PIR rules POC bench',
        pir_rescan_days: rescanDays,
        pir_filters: buildGroup([]),
        pir_criteria: pir.criteria,
        authorized_members: [
          { id: ADMIN_ID, access_right: MEMBER_ACCESS_RIGHT_ADMIN },
          { id: MEMBER_ACCESS_ALL, access_right: MEMBER_ACCESS_RIGHT_VIEW },
        ],
      });
      created.push({ id: (stored as BasicStoreEntityPir).internal_id, name: pir.name, criteria: pir.criteria.length, status: 'created' });
    }
  }
  console.table(created);
  const pirIds = created.map((pir) => pir.id);
  console.log(`[PIR-BENCH] ${isDryRun ? 'Validated' : 'Created or kept'} ${created.length} PIRs. Metrics per PIR, from opencti-graphql:\n${buildJqCommands(pirIds, RUN_STARTED_AT)}`);
  console.log(RUN_GUIDANCE);
  if (isWatch) {
    await watchPirsLag(context, pirIds);
    // The creation scans (--rescan-days > 0) run in the platform server: wait for them too.
    await watchPirsRescan(context, pirIds);
  }
};

const isDryRunMode = process.argv.includes('--dry-run');
try {
  if (!isDryRunMode) {
    // A script does not boot the platform: connect to the databases the cache and the PIR creation need.
    await searchEngineInit();
    await redisInit();
    await rabbitMQInit();
    await cacheManager.start();
  }
  await scriptPirBench();
} catch (e) {
  logApp.error('[PIR-BENCH] Bench PIRs creation failed', { cause: e });
  process.exitCode = 1;
} finally {
  if (!isDryRunMode) {
    await cacheManager.shutdown();
  }
  process.exit();
}
