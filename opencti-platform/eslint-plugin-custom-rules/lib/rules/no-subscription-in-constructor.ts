import type { Rule } from 'eslint';
import { createRunsWith } from '../utils/runs-with.ts';

interface Node {
  type: string;
  kind?: string;
  name?: string;
  callee?: Node;
  property?: Node;
  value?: Node;
  parent?: Node;
}

const isRequestSubscriptionCall = (node: Node): boolean => {
  const callee = node.callee;
  if (!callee) return false;
  if (callee.type === 'Identifier') return callee.name === 'requestSubscription';
  if (callee.type === 'MemberExpression') return callee.property?.type === 'Identifier' && callee.property.name === 'requestSubscription';
  return false;
};

// The innermost constructor around the call, if any: the function of a `constructor` method.
const enclosingConstructor = (ancestors: Node[]): Node | undefined => {
  for (let i = ancestors.length - 1; i > 0; i -= 1) {
    const parent = ancestors[i - 1];
    if (parent.type === 'MethodDefinition' && parent.kind === 'constructor' && parent.value === ancestors[i]) return ancestors[i];
  }
  return undefined;
};

const rule: Rule.RuleModule = {
  meta: {
    type: 'problem',
    docs: {
      description: 'Disallow opening a Relay subscription in a class constructor',
    },
    schema: [],
    messages: {
      subscriptionInConstructor: '`requestSubscription` in a constructor subscribes as soon as the component is created, even when what it shows is hidden, and never follows a change of its props. Mount the component only while it is visible, and subscribe in `componentDidMount` (or with `useSubscription` in a function component).',
    },
  },
  create: (context) => {
    // The constructor body runs at construction, and so do the functions it calls (an IIFE, a local helper).
    // A callback it only stores or registers runs later: not reported.
    const runsWith = createRunsWith(context);
    return {
      CallExpression: (callNode: unknown) => {
        const node = callNode as Node;
        if (!isRequestSubscriptionCall(node)) return;
        const ancestors = context.sourceCode.getAncestors(callNode as never) as unknown as Node[];
        const constructorFn = enclosingConstructor(ancestors);
        if (!constructorFn || !runsWith(node, constructorFn)) return;
        context.report({ node: callNode as never, messageId: 'subscriptionInConstructor' });
      },
    } as Rule.RuleListener;
  },
};

export default rule;
