import type { Rule } from 'eslint';
import { createRunsWith } from '../utils/runs-with.ts';

interface Node {
  type: string;
  name?: string;
  callee?: Node;
  property?: Node;
  arguments?: Node[];
  parent?: Node;
  value?: unknown;
}

const FUNCTION_TYPES = new Set(['FunctionExpression', 'ArrowFunctionExpression']);
const EFFECT_HOOKS = new Set(['useEffect', 'useLayoutEffect']);

const calleeName = (node: Node): string | null => {
  const callee = node.callee;
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name ?? null;
  if (callee.type === 'MemberExpression' && callee.property?.type === 'Identifier') return callee.property.name ?? null;
  return null;
};

// React treats an explicit `undefined` or `null` like a missing dependency array: the effect runs after every render.
const isMissingDeps = (deps: Node): boolean => (deps.type === 'Identifier' && deps.name === 'undefined')
  || (deps.type === 'Literal' && deps.value === null);

const isEffectWithoutDeps = (node: Node): boolean => {
  if (node.type !== 'CallExpression') return false;
  const name = calleeName(node);
  if (!name || !EFFECT_HOOKS.has(name)) return false;
  const args = node.arguments ?? [];
  if (args.length === 0 || !FUNCTION_TYPES.has(args[0].type)) return false;
  return args.length === 1 || isMissingDeps(args[1]);
};

const rule: Rule.RuleModule = {
  meta: {
    type: 'problem',
    docs: {
      description: 'Disallow opening a Relay subscription in an effect that has no dependency array',
    },
    schema: [],
    messages: {
      subscriptionEffectWithoutDeps: 'This `{{ hook }}` has no dependency array: it runs after every render, so it disposes and reopens its subscription each time. Pass the variables of the subscription as dependencies (for example `[id]`), or use `useSubscription` with a memoized config.',
    },
  },
  create: (context) => {
    const reported = new Set<unknown>();
    // A subscription opened in a function the effect only stores or registers is deferred: not reported.
    const runsWith = createRunsWith(context);
    return {
      CallExpression: (callNode: unknown) => {
        if (calleeName(callNode as Node) !== 'requestSubscription') return;
        const ancestors = context.sourceCode.getAncestors(callNode as never) as unknown as Node[];
        // The innermost effect around the call is the one that opens the subscription.
        for (let i = ancestors.length - 1; i >= 0; i -= 1) {
          const ancestor = ancestors[i];
          if (ancestor.type === 'CallExpression' && EFFECT_HOOKS.has(calleeName(ancestor) ?? '')) {
            const effectCallback = ancestor.arguments?.[0];
            // The call must be in the callback of the effect, through functions the effect runs.
            if (!effectCallback || ancestors[i + 1] !== effectCallback) return;
            if (!runsWith(callNode as Node, effectCallback)) return;
            if (isEffectWithoutDeps(ancestor) && !reported.has(ancestor)) {
              reported.add(ancestor);
              context.report({
                node: ancestor as never,
                messageId: 'subscriptionEffectWithoutDeps',
                data: { hook: calleeName(ancestor) ?? 'useEffect' },
              });
            }
            return;
          }
        }
      },
    } as Rule.RuleListener;
  },
};

export default rule;
