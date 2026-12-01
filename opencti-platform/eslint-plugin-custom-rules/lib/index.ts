import type { ESLint } from 'eslint';
import noDeprecatedComponents from './rules/no-deprecated-components.ts';
import noElkClientInstanceof from './rules/no-elk-client-instanceof.ts';
import noFragmentRefAnchor from './rules/no-fragment-ref-anchor.ts';
import noObjectHeaderSet from './rules/no-object-header-set.ts';
import noReplacedComponents from './rules/no-replaced-components.ts';
import noRouteNeedsLiteral from './rules/no-route-needs-literal.ts';

// A full plugin object (meta + rules): ESLint and oxlint's jsPlugins both load it as is.
const plugin: ESLint.Plugin = {
  meta: { name: 'eslint-plugin-custom-rules' },
  rules: {
    'no-deprecated-components': noDeprecatedComponents,
    'no-elk-client-instanceof': noElkClientInstanceof,
    'no-fragment-ref-anchor': noFragmentRefAnchor,
    'no-object-header-set': noObjectHeaderSet,
    'no-replaced-components': noReplacedComponents,
    'no-route-needs-literal': noRouteNeedsLiteral,
  },
};

export default plugin;
