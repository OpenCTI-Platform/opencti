import type { Rule } from 'eslint';

const ENGINE_CLIENTS = new Set(['ElkClient', 'Elk8Client', 'Elk9Client', 'OpenClient']);

const rule: Rule.RuleModule = {
  meta: {
    type: 'problem',
    docs: {
      description: 'Disallow instanceof checks against the search engine client classes',
    },
    schema: [],
    messages: {
      useIsElkEngine: 'Use isElkEngine() instead: the Elasticsearch 8 and 9 clients are distinct classes, an instanceof check misses one of them.',
    },
  },
  create: (context) => ({
    BinaryExpression: (node) => {
      if (node.operator === 'instanceof' && node.right.type === 'Identifier' && ENGINE_CLIENTS.has(node.right.name)) {
        context.report({ node, messageId: 'useIsElkEngine' });
      }
    },
  }),
};

export default rule;
