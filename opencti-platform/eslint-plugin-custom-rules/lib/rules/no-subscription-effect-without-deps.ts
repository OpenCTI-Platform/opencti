import type { Rule } from 'eslint';

interface Node {
  type: string;
  name?: string;
  callee?: Node;
  property?: Node;
  arguments?: Node[];
  parent?: Node;
  id?: Node | null;
  init?: Node | null;
  range?: [number, number];
}

const FUNCTION_TYPES = new Set(['FunctionExpression', 'ArrowFunctionExpression']);
const NESTED_FUNCTION_TYPES = new Set([...FUNCTION_TYPES, 'FunctionDeclaration']);
const EFFECT_HOOKS = new Set(['useEffect', 'useLayoutEffect']);

const calleeName = (node: Node): string | null => {
  const callee = node.callee;
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name ?? null;
  if (callee.type === 'MemberExpression' && callee.property?.type === 'Identifier') return callee.property.name ?? null;
  return null;
};

const isEffectWithoutDeps = (node: Node): boolean => {
  if (node.type !== 'CallExpression') return false;
  const name = calleeName(node);
  if (!name || !EFFECT_HOOKS.has(name)) return false;
  const args = node.arguments ?? [];
  return args.length === 1 && FUNCTION_TYPES.has(args[0].type);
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
    const isInside = (node: Node, container: Node) => !!node.range && !!container.range
      && node.range[0] >= container.range[0] && node.range[1] <= container.range[1];
    // A node runs with the effect when every function between it and the effect callback runs with the effect.
    // A function nested in the effect runs with it only when the effect calls it: an IIFE, or a local helper
    // called from code that itself runs with the effect. Any other function is deferred (an event handler, a
    // stored callback, a timer, the cleanup): the effect does not open its subscription.
    // `visiting` breaks recursion cycles (a helper calling itself); a cycle counts as not running.
    const runsInEffect = (node: Node, effectCallback: Node, visiting: Set<Node>): boolean => {
      let current = node.parent;
      while (current && current !== effectCallback) {
        if (NESTED_FUNCTION_TYPES.has(current.type) && !functionRunsWithEffect(current, effectCallback, visiting)) return false;
        current = current.parent;
      }
      return current === effectCallback;
    };
    const functionRunsWithEffect = (fn: Node, effectCallback: Node, visiting: Set<Node>): boolean => {
      if (visiting.has(fn)) return false;
      visiting.add(fn);
      try {
        const { parent } = fn;
        if (parent?.type === 'CallExpression' && parent.callee === fn) return runsInEffect(parent, effectCallback, visiting);
        let declaration: Node | undefined;
        if (fn.type === 'FunctionDeclaration') declaration = fn;
        else if (parent?.type === 'VariableDeclarator' && parent.init === fn && parent.id?.type === 'Identifier') declaration = parent;
        if (!declaration) return false;
        return context.sourceCode.getDeclaredVariables(declaration as never).some((variable) => variable.references.some((reference) => {
          const identifier = reference.identifier as unknown as Node;
          return identifier.parent?.type === 'CallExpression' && identifier.parent.callee === identifier
            && isInside(identifier, effectCallback) && !isInside(identifier, fn)
            && runsInEffect(identifier.parent, effectCallback, visiting);
        }));
      } finally {
        visiting.delete(fn);
      }
    };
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
            if (!runsInEffect(callNode as Node, effectCallback, new Set())) return;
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
