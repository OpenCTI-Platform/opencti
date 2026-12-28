import type { Rule } from 'eslint';
import noDeprecatedComponents from './rules/no-deprecated-components.ts';
import noFragmentRefAnchor from './rules/no-fragment-ref-anchor.ts';
import noReplacedComponents from './rules/no-replaced-components.ts';
import noSubscriptionEffectWithoutDeps from './rules/no-subscription-effect-without-deps.ts';
import noSubscriptionInConstructor from './rules/no-subscription-in-constructor.ts';

const rules: Record<string, Rule.RuleModule> = {
  'no-deprecated-components': noDeprecatedComponents,
  'no-fragment-ref-anchor': noFragmentRefAnchor,
  'no-replaced-components': noReplacedComponents,
  'no-subscription-effect-without-deps': noSubscriptionEffectWithoutDeps,
  'no-subscription-in-constructor': noSubscriptionInConstructor,
};

export default rules;
