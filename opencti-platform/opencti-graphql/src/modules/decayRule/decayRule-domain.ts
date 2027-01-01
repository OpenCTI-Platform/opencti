import moment, { type Moment } from 'moment/moment';
import type { AuthContext, AuthUser } from '../../types/user';
import { countAllThings, type EntityOptions, fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import type { DecayRuleAddInput, EditInput, Label, MarkingDefinition, QueryDecayRulesArgs } from '../../generated/graphql';
import { FilterMode } from '../../generated/graphql';
import { booleanTrueFilter } from '../../utils/filtering/filtering-utils';
import { type BasicStoreEntityDecayRule, ENTITY_TYPE_DECAY_RULE, type StoreEntityDecayRule } from './decayRule-types';
import { createInternalObject } from '../../domain/internalObject';
import { now } from '../../utils/format';
import { getEntitiesListFromCache } from '../../database/cache';
import { READ_INDEX_STIX_DOMAIN_OBJECTS } from '../../database/utils';
import { SYSTEM_USER } from '../../utils/access';
import { FunctionalError, ValidationError } from '../../config/errors';
import { deleteElementById, updateAttribute } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import { BUS_TOPICS } from '../../config/conf';
import { ABSTRACT_INTERNAL_OBJECT, INPUT_CREATED_BY, INPUT_LABELS, INPUT_MARKINGS } from '../../schema/general';
import { notify } from '../../database/redis';
import {
  ENTITY_DOMAIN_NAME,
  ENTITY_HASHED_OBSERVABLE_ARTIFACT,
  ENTITY_HASHED_OBSERVABLE_STIX_FILE,
  ENTITY_IPV4_ADDR,
  ENTITY_IPV6_ADDR,
  ENTITY_URL,
} from '../../schema/stixCyberObservable';
import { unshiftAll } from '../../utils/arrayUtil';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import { flattenCustomFieldValuesForStix } from '../customField/custom-field-stix-utils';
import { convertTypeToStixType } from '../../database/stix-2-1-converter';
import { isStixMatchFilterGroup, validateFilterGroupForStixMatch } from '../../utils/filtering/filtering-stix/stix-filtering';
import { addDecayRuleCreationCount } from '../../manager/telemetryManager';

const DECAY_FACTOR: number = 3.0;
const MAX_DECAY_LIFETIME = 100000;

const validateDecayLifetime = (decayLifetime: number) => {
  if (!Number.isInteger(decayLifetime) || decayLifetime < 1 || decayLifetime > MAX_DECAY_LIFETIME) {
    throw ValidationError(`The decay lifetime must be an integer between 1 and ${MAX_DECAY_LIFETIME} days`, 'decay_lifetime');
  }
};

export interface DecayChartData {
  live_score_serie: DecayHistoryChart[];
}

export interface DecayModel {
  decay_lifetime: number; // in days
  decay_pound: number; // can be changed in other model when feature is ready.
  decay_points?: number[]; // reactions points, optional in the schema
  decay_revoke_score: number; // revoked when score is <= 20
}

export interface DecayRuleConfiguration extends DecayModel {
  id?: string;
  name: string;
  description: string;
  decay_filters?: string;
  order: number; // low priority = 0
  active: boolean;
}

export interface ComputeDecayChartInput {
  scoreList: number[];
  decayBaseScore: number;
  decayBaseScoreDate: Date;
  decayRule: DecayModel;
  decayHistory: DecayHistoryChart[];
}

// for storage on elastic
export interface DecayHistory {
  updated_at: Date;
  score: number;
  updated_by: string;
}

export interface DecayHistoryChart {
  updated_at: Date;
  score: number;
}

export interface DecayLiveDetails {
  live_score: number;
  live_points: DecayHistoryChart[];
}

export const dayToMs = (days: number) => {
  return days * 24 * 60 * 60 * 1000;
};

export const findById = (context: AuthContext, user: AuthUser, id: string) => {
  return storeLoadById<BasicStoreEntityDecayRule>(context, user, id, ENTITY_TYPE_DECAY_RULE);
};

export const findDecayRulePaginated = (context: AuthContext, user: AuthUser, args: QueryDecayRulesArgs) => {
  return pageEntitiesConnection<BasicStoreEntityDecayRule>(context, user, [ENTITY_TYPE_DECAY_RULE], args);
};

export const findAllDecayRules = (context: AuthContext, user: AuthUser, args: EntityOptions<BasicStoreEntityDecayRule> = {}) => {
  return fullEntitiesList<BasicStoreEntityDecayRule>(context, user, [ENTITY_TYPE_DECAY_RULE], args);
};

// The name is not unique on the platform: every rule, built-in or not, that has exactly this name.
// The engine matches a name without its case, but two names that differ by their case are two rules.
export const findDecayRulesByName = async (context: AuthContext, user: AuthUser, name: string) => {
  const rules = await findAllDecayRules(context, user, {
    filters: { mode: FilterMode.And, filters: [{ key: ['name'], values: [name] }], filterGroups: [] },
  });
  return rules.filter((rule) => rule.name === name);
};

/**
 * The decay rules and their exclusions select an indicator with stix filtering, at its creation (checkDecayRules):
 * their filters are validated as such when saved, a key stix filtering does not support would make the creation fail.
 */
export const validateDecayFilters = async (context: AuthContext, user: AuthUser, filters?: string | null) => {
  if (!filters) return; // no filters: the rule applies to every indicator
  const filterGroup = JSON.parse(filters);
  // An empty group is validated too: its format is checked when matching, as the format of any other group
  if (filterGroup) {
    await validateFilterGroupForStixMatch(context, user, filterGroup);
  }
};

export const addDecayRule = async (context: AuthContext, user: AuthUser, input: DecayRuleAddInput, builtIn?: boolean) => {
  validateDecayLifetime(input.decay_lifetime);
  if (!builtIn) {
    await validateDecayFilters(context, user, input.decay_filters);
  }
  const defaultOps = {
    created_at: now(),
    updated_at: now(),
    active: input.active || false,
    built_in: builtIn || false,
  };

  if (input.decay_points) {
    input.decay_points.sort().reverse();

    // cannot use array.filter on a read-only array.
    for (let i = input.decay_points.length - 1; i >= 0; i -= 1) {
      if (input.decay_points[i] < 0) {
        input.decay_points.splice(i, 1);
      }
    }
  }

  const decayRuleInput = { ...input, ...defaultOps };
  const created = await createInternalObject<StoreEntityDecayRule>(context, user, decayRuleInput, ENTITY_TYPE_DECAY_RULE);
  if (!builtIn) {
    await addDecayRuleCreationCount();
  }
  return created;
};

export const fieldPatchDecayRule = async (context: AuthContext, user: AuthUser, id: string, input: EditInput[]) => {
  const finalInput = [...input];
  const decayRule = await findById(context, user, id);
  if (!decayRule) {
    throw FunctionalError(`Decay rule ${id} cannot be found`);
  }
  if (decayRule.built_in) {
    throw FunctionalError(`Cannot update built-in decay rule ${id}`);
  }

  finalInput
    .filter((editInput) => editInput.key === 'decay_lifetime')
    .forEach((editInput) => validateDecayLifetime(Number(editInput.value[0])));

  // When the key is repeated, the last decay_filters edit is the one stored: it is the one validated
  const decayFiltersInput = finalInput.findLast((editInput) => editInput.key === 'decay_filters');
  if (decayFiltersInput) {
    await validateDecayFilters(context, user, decayFiltersInput.value[0]);
  }

  const decayPointsInput = finalInput.find((editInput) => editInput.key === 'decay_points');
  if (decayPointsInput) {
    decayPointsInput.value.sort().reverse();

    // cannot use array.filter on a read-only array.
    for (let i = decayPointsInput.value.length - 1; i >= 0; i -= 1) {
      if (decayPointsInput.value[i] < 0) {
        decayPointsInput.value.splice(i, 1);
      }
    }
  }

  const { element } = await updateAttribute<StoreEntityDecayRule>(context, user, id, ENTITY_TYPE_DECAY_RULE, finalInput);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for decay rule \`${element.name}\``,
    context_data: { id, entity_type: ENTITY_TYPE_DECAY_RULE, input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_DECAY_RULE].EDIT_TOPIC, element, user);
};

export const deleteDecayRule = async (context: AuthContext, user: AuthUser, id: string) => {
  const decayRule = await findById(context, user, id);
  if (!decayRule) {
    throw FunctionalError(`Decay rule ${id} cannot be found`);
  }
  if (decayRule.built_in) {
    throw FunctionalError(`Cannot delete built-in decay rule ${id}`);
  }
  const deleted = await deleteElementById<StoreEntityDecayRule>(context, user, id, ENTITY_TYPE_DECAY_RULE);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes decay rule \`${deleted.name}\``,
    context_data: { id, entity_type: ENTITY_TYPE_DECAY_RULE, input: deleted },
  });
  await notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].DELETE_TOPIC, decayRule, user);
  return id;
};

export const countAppliedIndicators = async (context: AuthContext, user: AuthUser, decayRule: BasicStoreEntityDecayRule) => {
  return countAllThings(context, user, {
    indices: [READ_INDEX_STIX_DOMAIN_OBJECTS],
    filters: {
      mode: FilterMode.And,
      filters: [
        { key: ['entity_type'], values: ['Indicator'] }, // TODO fix cyclic dep with ENTITY_TYPE_INDICATOR
        { key: ['revoked'], values: ['false'] },
        { key: ['decay_applied_rule.decay_rule_id'], values: [decayRule.id] },
      ],
      filterGroups: [],
    },
  });
};

/**
 * Compute all time scores needed to draw the chart from base score to 0.
 */
export const computeScoreList = (maxScore: number): number[] => {
  const scoreArray: number[] = [];
  for (let i = maxScore; i >= 0; i -= 1) {
    scoreArray.push(i);
  }
  return scoreArray;
};

/**
 * Calculate the elapsed time (in days) from start data to get a score value. With polynomial implementation (MISP approach)
 * @param initialScore initial indicator score, usually between 100 and 0.
 * @param score the score value requested to calculate time
 * @param model decay configuration to use.
 */
export const computeTimeFromExpectedScore = (initialScore: number, score: number, model: DecayModel) => {
  if (initialScore === 0) { // Can't divide by 0 when the initial score is 0
    return 0;
  }
  if (model.decay_pound && model.decay_lifetime) {
    return (Math.E ** (Math.log(1 - (score / initialScore)) * (DECAY_FACTOR * model.decay_pound))) * model.decay_lifetime;
  }
  return 0;
};

/**
 * Compute all data point (x as time, y as score value) needed to draw the decay mathematical curve as time serie.
 * If Decay has been reset, add point before current decay start date.
 * @param computeChartInput all data required to compute the decay curve
 * @param userId
 */
export const computeChartDecayAlgoSerie = (computeChartInput: ComputeDecayChartInput): DecayHistoryChart[] => {
  if (computeChartInput) {
    const decayData: DecayHistoryChart[] = [];
    const startDateInMs = moment(computeChartInput.decayBaseScoreDate).valueOf();
    computeChartInput.scoreList.forEach((scoreValue) => {
      const timeForScore = dayToMs(computeTimeFromExpectedScore(computeChartInput.decayBaseScore, scoreValue, computeChartInput.decayRule));
      const point: DecayHistoryChart = { updated_at: moment(startDateInMs + timeForScore).toDate(), score: scoreValue };
      decayData.push(point);
    });

    // When decay has been reset, we add stable score before the start point of last decay.
    if (computeChartInput.decayHistory && computeChartInput.decayHistory.length > 0) {
      const orderedDecayHistoryAsc = [...computeChartInput.decayHistory];

      let i = 0;
      const scoreInThePast: DecayHistoryChart[] = [];
      while (i < orderedDecayHistoryAsc.length && orderedDecayHistoryAsc[i].updated_at < computeChartInput.decayBaseScoreDate) {
        const historyPointToProcess = orderedDecayHistoryAsc[i];
        scoreInThePast.push({ updated_at: historyPointToProcess.updated_at, score: historyPointToProcess.score });
        if (i + 1 < orderedDecayHistoryAsc.length) {
          scoreInThePast.push({ updated_at: orderedDecayHistoryAsc[i + 1].updated_at, score: historyPointToProcess.score });
        } else {
          // If this is the last history point, add a transition point at decayBaseScoreDate with the same score
          scoreInThePast.push({ updated_at: computeChartInput.decayBaseScoreDate, score: historyPointToProcess.score });
        }
        i += 1;
      }
      unshiftAll(decayData, scoreInThePast);
    }
    return decayData;
  }
  return [];
};

export const getDecaySettingsChartData = async (context: AuthContext, user: AuthUser, decayRule: BasicStoreEntityDecayRule) => {
  const scoreListForChart = computeScoreList(100);
  const chartCurveData: ComputeDecayChartInput = {
    decayBaseScore: 100,
    decayBaseScoreDate: new Date(),
    decayRule: decayRule as DecayModel,
    scoreList: scoreListForChart,
    decayHistory: [],
  };
  const liveScoreSerie = computeChartDecayAlgoSerie(chartCurveData);

  const chartData: DecayChartData = {
    live_score_serie: liveScoreSerie,
  };
  return chartData;
};

// region init built-in decay rules
export const FALLBACK_DECAY_RULE: DecayRuleConfiguration = {
  name: 'Built-in default',
  description: 'Built-in decay rule for all indicators that do not match any other decay rule.',
  decay_lifetime: 470, // 1 year
  decay_pound: 0.35,
  decay_points: [80, 50],
  decay_revoke_score: 20,
  decay_filters: undefined, // Matches all
  order: 0,
  active: true,
};
export const BUILT_IN_DECAY_RULE_FILE_ARTEFACT: DecayRuleConfiguration = {
  name: 'Built-in files and artifact',
  description: 'Built-in decay rule for indicators with files or artefact as main observable type.',
  decay_lifetime: 460,
  decay_pound: 0.3,
  decay_points: [80],
  decay_revoke_score: 20,
  decay_filters: JSON.stringify({
    mode: 'and',
    filters: [
      {
        key: ['x_opencti_main_observable_type'],
        operator: 'eq',
        values: [ENTITY_HASHED_OBSERVABLE_STIX_FILE, ENTITY_HASHED_OBSERVABLE_ARTIFACT],
        mode: 'or',
      },
    ],
    filterGroups: [],
  }),
  order: 1,
  active: true,
};

export const BUILT_IN_DECAY_RULE_IP_URL: DecayRuleConfiguration = {
  name: 'Built-in IP and URL',
  description: 'Built-in decay rule for indicators with IP or URL as main observable type.',
  decay_lifetime: 47,
  decay_pound: 0.55,
  decay_points: [80, 50],
  decay_revoke_score: 20,
  decay_filters: JSON.stringify({
    mode: 'and',
    filters: [
      {
        key: ['x_opencti_main_observable_type'],
        operator: 'eq',
        values: [ENTITY_IPV4_ADDR, ENTITY_IPV6_ADDR, ENTITY_URL],
        mode: 'or',
      },
    ],
    filterGroups: [],
  }),
  order: 1,
  active: true,
};

export const BUILT_IN_DECAY_RULE_DOMAIN_NAME: DecayRuleConfiguration = {
  name: 'Built-in domain name',
  description: 'Built-in decay rule for indicators with domain name as main observable type.',
  decay_lifetime: 300,
  decay_pound: 0.7,
  decay_points: [80, 50],
  decay_revoke_score: 20,
  decay_filters: JSON.stringify({
    mode: 'and',
    filters: [
      {
        key: ['x_opencti_main_observable_type'],
        operator: 'eq',
        values: [ENTITY_DOMAIN_NAME],
        mode: 'or',
      },
    ],
    filterGroups: [],
  }),
  order: 1,
  active: true,
};

export const BUILT_IN_DECAY_RULES = [
  BUILT_IN_DECAY_RULE_DOMAIN_NAME,
  BUILT_IN_DECAY_RULE_IP_URL,
  BUILT_IN_DECAY_RULE_FILE_ARTEFACT,
  FALLBACK_DECAY_RULE,
];

/**
 * Check on start if built-in decay rule are in the database. If not add them.
 * @param context
 * @param user
 */
export const initDecayRules = async (context: AuthContext, user: AuthUser) => {
  const args = { filters: booleanTrueFilter('built_in') };
  const currentBuiltInDecayRules = await fullEntitiesList<BasicStoreEntityDecayRule>(context, user, [ENTITY_TYPE_DECAY_RULE], args);
  if (currentBuiltInDecayRules.length === 0) {
    // no built-in decay rule, we should create the default ones
    const defaultDecayRules = [...BUILT_IN_DECAY_RULES];
    for (let index = 0; index < defaultDecayRules.length; index += 1) {
      const decayRule = defaultDecayRules[index];
      await addDecayRule(context, user, decayRule, true);
    }
  }
};

// end region

export type ResolvedDecayRule = Record<string, any>;

const getActiveDecayRules = async (context: AuthContext) => {
  const decayRuleList = await getEntitiesListFromCache<BasicStoreEntityDecayRule>(context, SYSTEM_USER, ENTITY_TYPE_DECAY_RULE);
  return decayRuleList.filter((rule) => rule.active);
};

export const checkDecayRules = async (context: AuthContext, user: AuthUser, resolvedIndicator: ResolvedDecayRule) => {
  const enabledRules = await getActiveDecayRules(context);

  const formattedIndicator = {
    ...resolvedIndicator,
    type: convertTypeToStixType(resolvedIndicator.entity_type),
    object_marking_refs: (resolvedIndicator[INPUT_MARKINGS] ?? []).map((marking: MarkingDefinition) => marking.standard_id),
    created_by_ref: resolvedIndicator[INPUT_CREATED_BY]?.standard_id ?? '',
    labels: (resolvedIndicator[INPUT_LABELS] ?? []).map((label: Label) => label.value),
    extensions: {
      [STIX_EXT_OCTI]: {
        main_observable_type: resolvedIndicator.x_opencti_main_observable_type,
        creator_ids: [user.internal_id],
        ...flattenCustomFieldValuesForStix(resolvedIndicator.custom_field_values),
      },
    },
  } as ResolvedDecayRule;

  const availableRules = [];
  for (let i = 0; i < enabledRules.length; i += 1) {
    if (enabledRules[i].decay_filters) {
      const filterGroup = JSON.parse(enabledRules[i].decay_filters);
      const result = await isStixMatchFilterGroup(context, user, formattedIndicator, filterGroup);
      if (result) availableRules.push(enabledRules[i]);
    } else {
      availableRules.push(enabledRules[i]);
    }
  }
  const sortedAvailableRules = availableRules.sort((a, b) => b.order - a.order);
  return sortedAvailableRules[0];
};

// region decay compute

/**
 * Calculate the indicator score at a time (in days). With polynomial implementation (MISP approach).
 * @param initialScore initial indicator score, usually between 100 and 0.
 * @param daysFromStart elapsed time in days since the start point.
 * @param rule decay configuration to use.
 */
export const computeScoreFromExpectedTime = (initialScore: number, daysFromStart: number, rule: DecayModel) => {
  if (!rule) {
    return initialScore;
  }
  if (daysFromStart > rule.decay_lifetime) return 0;
  if (daysFromStart <= 0) return initialScore;
  return initialScore * (1 - ((daysFromStart / rule.decay_lifetime) ** (1 / (DECAY_FACTOR * rule.decay_pound))));
};

export const computeDecayPointReactionDate = (initialScore: number, model: DecayModel, startDate: Moment, decayPoint: number) => {
  const daysDelay = computeTimeFromExpectedScore(initialScore, decayPoint, model);
  const duration = moment.duration(daysDelay, 'days');
  return moment(startDate).add(duration.asMilliseconds(), 'ms').toDate();
};

export const computeNextScoreReactionDate = (initialScore: number, stableScore: number, model: DecayModel, startDate: Moment) => {
  if (model.decay_points && model.decay_points.length > 0) {
    const nextKeyPoint = model.decay_points.find((p) => p < stableScore) || model.decay_revoke_score;
    return computeDecayPointReactionDate(initialScore, model, startDate, nextKeyPoint);
  }
  return null;
};
