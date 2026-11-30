import type { Rule } from 'eslint';

interface Node {
  type: string;
  kind?: string;
  name?: string;
  callee?: Node;
  property?: Node;
  value?: Node;
  parent?: Node;
}

const FUNCTION_TYPES = new Set(['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration']);

const isRequestSubscriptionCall = (node: Node): boolean => {
  const callee = node.callee;
  if (!callee) return false;
  if (callee.type === 'Identifier') return callee.name === 'requestSubscription';
  if (callee.type === 'MemberExpression') return callee.property?.type === 'Identifier' && callee.property.name === 'requestSubscription';
  return false;
};

// The innermost function around the call decides when it runs: the constructor
// body runs at construction, a callback defined there runs later.
const isInConstructorBody = (ancestors: Node[]): boolean => {
  for (let i = ancestors.length - 1; i >= 0; i -= 1) {
    const ancestor = ancestors[i];
    if (FUNCTION_TYPES.has(ancestor.type)) {
      const parent = ancestors[i - 1];
      return parent?.type === 'MethodDefinition' && parent.kind === 'constructor' && parent.value === ancestor;
    }
  }
  return false;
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
    return {
      CallExpression: (callNode: unknown) => {
        const node = callNode as Node;
        if (!isRequestSubscriptionCall(node)) return;
        const ancestors = context.sourceCode.getAncestors(callNode as never) as unknown as Node[];
        if (!isInConstructorBody(ancestors)) return;
        context.report({ node: callNode as never, messageId: 'subscriptionInConstructor' });
      },
    } as Rule.RuleListener;
  },
};

export default rule;
