import type { RuleRuntime } from '../types/rules';
import type { BasicRuleEntity } from '../types/store';
import { ENTITY_TYPE_RULE, ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import AttributedToAttributedRule from '../rules/attributed-to-attributed/AttributedToAttributedRule';
import AttributionIndicatorIndicatesRule from '../rules/attribution-indicator-indicates/AttributionIndicatorIndicatesRule';
import AttributionObservableRelatedRule from '../rules/attribution-observable-related/AttributionObservableRelatedRule';
import AttributionTargetsRule from '../rules/attribution-targets/AttributionTargetsRule';
import AttributionUseRule from '../rules/attribution-use/AttributionUseRule';
import BelongsToAttributedRule from '../rules/belongs-to-attributed/BelongsToAttributedRule';
import RuleLocalizationOfTargets from '../rules/localization-of-targets/LocalizationOfTargetsRule';
import InfrastructureObservableRelatedRule from '../rules/infrastructure-observable-related/InfrastructureObservableRelatedRule';
import LocatedAtLocatedRule from '../rules/located-at-located/LocatedAtLocatedRule';
import LocationTargetsRule from '../rules/location-targets/LocationTargetsRule';
import ParticipateToParts from '../rules/participate-to-parts/ParticipateToPartsRule';
import RuleObservableRelatedObservable from '../rules/observable-related/ObservableRelatedRule';
import RuleObserveSighting from '../rules/observed-sighting/ObserveSightingRule';
import PartOfPartRule from '../rules/part-of-part/PartOfPartRule';
import PartOfTargetsRule from '../rules/part-of-targets/PartOfTargetsRule';
import RuleSightingIncident from '../rules/sighting-incident/SightingIncidentRule';
import RelatedToRelatedRule from '../rules/related-to-related/RelatedToRelatedRule';
import IndicateSightedRule from '../rules/indicate-sighted/IndicateSightedRule';
import SightingObservableRule from '../rules/sighting-observable/SightingObservableRule';
import SightingIndicatorRule from '../rules/sighting-indicator/SightingIndicatorRule';
import ReportRefIdentityPartOfRule from '../rules/report-refs-identity-part-of/ReportRefIdentityPartOfRule';
import ReportRefsIndicatorBasedOnRule from '../rules/report-refs-indicator-based-on/ReportRefIndicatorBasedOnRule';
import ReportRefObservableBasedOnRule from '../rules/report-refs-observable-based-on/ReportRefObservableBasedOnRule';
import ReportRefObservableBelongsToRule from '../rules/report-refs-observable-belongs-to/ReportRefObservableBelongsToRule';
import ReportRefsLocationLocatedAtRule from '../rules/report-refs-location-located-at/ReportRefLocationLocatedAtRule';
import ParentTechniqueUseRule from '../rules/parent-technique-use/ParentTechniqueUseRule';
import VulnerabilitySoftwareToSystemRule from '../rules/vulnerability-software-to-system/VulnerabilitySoftwareToSystemRule';
import { BUS_TOPICS, DEV_MODE, logApp } from '../config/conf';
import type { AuthContext, AuthUser } from '../types/user';
import { isEmptyField } from '../database/utils';
import { ResourceNotFoundError } from '../config/errors';
import { createEntity } from '../database/middleware';
import { createRuleTask } from './backgroundTask';
import { notify } from '../database/redis';
import { getEntitiesListFromCache } from '../database/cache';
import { isModuleActivated } from '../database/cluster-module';
import { publishUserAction } from '../listener/UserActionListener';
import VulnerabilitySoftwareToInfraRule from '../rules/vulnerability-software-to-infra/VulnerabilitySoftwareToInfraRule';
import VulnerabilityInfraToOrganizationRule from '../rules/vulnerability-infra-to-organization/VulnerabilityInfraToOrganizationRule';
import ParentNarrativeUseRule from '../rules/parent-narrative-use/ParentNarrativeUseRule';
import AttributionOriginRule from '../rules/attribution-origin/AttributionOriginRule';

export const RULES_DECLARATION: Array<RuleRuntime> = [
  AttributedToAttributedRule,
  AttributionIndicatorIndicatesRule,
  AttributionObservableRelatedRule,
  AttributionTargetsRule,
  AttributionUseRule,
  BelongsToAttributedRule,
  IndicateSightedRule,
  InfrastructureObservableRelatedRule,
  RuleLocalizationOfTargets,
  LocatedAtLocatedRule,
  LocationTargetsRule,
  ParticipateToParts,
  RuleObservableRelatedObservable,
  RuleObserveSighting,
  PartOfPartRule,
  PartOfTargetsRule,
  RuleSightingIncident,
  SightingObservableRule,
  SightingIndicatorRule,
  ReportRefIdentityPartOfRule,
  ReportRefsIndicatorBasedOnRule,
  ReportRefObservableBasedOnRule,
  ReportRefObservableBelongsToRule,
  ReportRefsLocationLocatedAtRule,
  ParentTechniqueUseRule,
  VulnerabilitySoftwareToSystemRule,
  VulnerabilitySoftwareToInfraRule,
  VulnerabilityInfraToOrganizationRule,
  ParentNarrativeUseRule,
  AttributionOriginRule,
];
if (DEV_MODE) {
  RULES_DECLARATION.push(RelatedToRelatedRule);
}

export const getRules = async (context: AuthContext, user: AuthUser): Promise<Array<RuleRuntime>> => {
  const rules = await getEntitiesListFromCache<BasicRuleEntity>(context, user, ENTITY_TYPE_RULE);
  return RULES_DECLARATION.map((def: RuleRuntime) => {
    const esRule = rules.find((e) => e.internal_id === def.id);
    const isActivated = esRule?.active === true;
    return { ...def, activated: isActivated };
  });
};

export const getActivatedRules = async (context: AuthContext, user: AuthUser): Promise<Array<RuleRuntime>> => {
  const rules = await getRules(context, user);
  return rules.filter((r) => r.activated);
};

export const getRule = async (context: AuthContext, user: AuthUser, id: string): Promise<RuleRuntime | undefined> => {
  const rules = await getRules(context, user);
  return rules.find((e) => e.id === id);
};

export const setRuleActivation = async (context: AuthContext, user: AuthUser, ruleId: string, active: boolean): Promise<RuleRuntime | undefined> => {
  const resolvedRule = await getRule(context, user, ruleId);
  if (isEmptyField(resolvedRule)) {
    throw ResourceNotFoundError(`Cant ${active ? 'enable' : 'disable'} undefined rule ${ruleId}`);
  }
  if (resolvedRule?.activated === active) {
    logApp.info(`rule ${resolvedRule.name} is already ${active ? 'activated' : 'deactivated'}`);
    return resolvedRule;
  }
  // Update the rule via upsert
  const rule = await createEntity(context, user, { internal_id: ruleId, active, update: true }, ENTITY_TYPE_RULE);
  // Notify configuration change for caching system
  await notify(BUS_TOPICS[ENTITY_TYPE_RULE].EDIT_TOPIC, rule, user);
  // Refresh the activated rules
  const isRuleEngineActivated = await isModuleActivated('RULE_ENGINE');
  const ruleTaskDescription = `rule ${rule.internal_id} ${active ? 'activation' : 'deactivation'}`;
  if (isRuleEngineActivated) {
    await createRuleTask(context, user, resolvedRule, { rule: ruleId, enable: active, description: ruleTaskDescription });
  }
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `${active ? 'activates' : 'deactivates'} rule \`${resolvedRule?.name}\``,
    context_data: { id: ruleId, entity_type: ENTITY_TYPE_SETTINGS, input: { id: ruleId, active } },
  });
  return getRule(context, user, ruleId);
};
