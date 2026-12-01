import type { Rule } from 'eslint';

const RESPONSES = new Set(['res', 'response']);
const METHODS = new Set(['set', 'header']);

const rule: Rule.RuleModule = {
  meta: {
    type: 'problem',
    docs: {
      description: 'Disallow the object form of res.set() / res.header()',
    },
    schema: [],
    messages: {
      objectForm: 'Use res.set(field, value) instead: the object form iterates with for...in and would also set headers from polluted prototype properties.',
    },
  },
  create: (context) => ({
    CallExpression: (node) => {
      const { callee } = node;
      if (callee.type !== 'MemberExpression' || callee.object.type !== 'Identifier' || callee.property.type !== 'Identifier') {
        return;
      }
      if (!RESPONSES.has(callee.object.name) || !METHODS.has(callee.property.name)) {
        return;
      }
      if (node.arguments.length === 1 && node.arguments[0].type === 'ObjectExpression') {
        context.report({ node, messageId: 'objectForm' });
      }
    },
  }),
};

export default rule;
