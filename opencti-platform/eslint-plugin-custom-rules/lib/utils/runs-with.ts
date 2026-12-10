import type { Rule } from 'eslint';

export interface RunsWithNode {
  type: string;
  parent?: RunsWithNode;
  callee?: RunsWithNode;
  id?: RunsWithNode | null;
  init?: RunsWithNode | null;
  range?: [number, number];
}

const NESTED_FUNCTION_TYPES = new Set(['FunctionExpression', 'ArrowFunctionExpression', 'FunctionDeclaration']);

const isInside = (node: RunsWithNode, container: RunsWithNode) => !!node.range && !!container.range
  && node.range[0] >= container.range[0] && node.range[1] <= container.range[1];

// Decides whether a node runs when a given function body runs (an effect callback, a constructor), as
// opposed to later. A node runs with the body when every function between it and the body runs with it.
// A nested function runs with the body only when the body calls it: an IIFE, or a local helper called
// from code that itself runs with the body. Any other function is deferred (an event handler, a stored
// callback, a timer, a cleanup). `visiting` breaks recursion cycles (a helper calling itself): a cycle
// counts as not running, so the check errs towards not reporting.
export const createRunsWith = (context: Rule.RuleContext) => {
  const functionRunsWith = (fn: RunsWithNode, body: RunsWithNode, visiting: Set<RunsWithNode>): boolean => {
    if (visiting.has(fn)) return false;
    visiting.add(fn);
    try {
      const { parent } = fn;
      if (parent?.type === 'CallExpression' && parent.callee === fn) return runsWithIn(parent, body, visiting);
      let declaration: RunsWithNode | undefined;
      if (fn.type === 'FunctionDeclaration') declaration = fn;
      else if (parent?.type === 'VariableDeclarator' && parent.init === fn && parent.id?.type === 'Identifier') declaration = parent;
      if (!declaration) return false;
      return context.sourceCode.getDeclaredVariables(declaration as never).some((variable) => variable.references.some((reference) => {
        const identifier = reference.identifier as unknown as RunsWithNode;
        const call = identifier.parent;
        return call?.type === 'CallExpression' && call.callee === identifier
          && isInside(identifier, body) && !isInside(identifier, fn)
          && runsWithIn(call, body, visiting);
      }));
    } finally {
      visiting.delete(fn);
    }
  };
  const runsWithIn = (node: RunsWithNode, body: RunsWithNode, visiting: Set<RunsWithNode>): boolean => {
    let current = node.parent;
    while (current && current !== body) {
      if (NESTED_FUNCTION_TYPES.has(current.type) && !functionRunsWith(current, body, visiting)) return false;
      current = current.parent;
    }
    return current === body;
  };
  return (node: RunsWithNode, body: RunsWithNode): boolean => runsWithIn(node, body, new Set());
};
