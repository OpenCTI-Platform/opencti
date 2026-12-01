import type { Rule } from 'eslint';

interface JsxNode {
  type: string;
  parent?: JsxNode;
  name?: { type: string; name?: string };
  value?: { type: string; expression?: { type: string } } | null;
  openingElement?: { name: { type: string; name?: string } };
}

const isInsideRoute = (node: JsxNode): boolean => {
  for (let current = node.parent; current; current = current.parent) {
    if (current.type === 'JSXElement' && current.openingElement?.name.name === 'Route') {
      return true;
    }
  }
  return false;
};

const rule: Rule.RuleModule = {
  meta: {
    type: 'problem',
    docs: {
      description: 'Disallow a literal capability list (needs={[...]}) inside a Route',
    },
    schema: [],
    messages: {
      useEntryGuard: 'Use EntryGuard: a route reads its capabilities from its menu entry, not from a copy.',
    },
  },
  create: (context) => {
    return {
      JSXAttribute: (jsxNode: unknown) => {
        const node = jsxNode as JsxNode;
        if (node.name?.name !== 'needs' || node.value?.type !== 'JSXExpressionContainer' || node.value.expression?.type !== 'ArrayExpression') {
          return;
        }
        if (isInsideRoute(node)) {
          context.report({ node: node.value.expression as never, messageId: 'useEntryGuard' });
        }
      },
    } as Rule.RuleListener;
  },
};

export default rule;
