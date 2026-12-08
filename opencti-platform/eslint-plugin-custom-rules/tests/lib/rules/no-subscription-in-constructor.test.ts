import { RuleTester } from 'eslint';
import parser from '@typescript-eslint/parser';
import rule from '../../../lib/rules/no-subscription-in-constructor.ts';

const ruleTester = new RuleTester({
  languageOptions: {
    parser,
    ecmaVersion: 2020,
    sourceType: 'module',
    parserOptions: {
      ecmaFeatures: { jsx: true },
    },
  },
});

ruleTester.run('no-subscription-in-constructor', rule, {
  valid: [
    {
      code: `class A extends Component {
        componentDidMount() { this.sub = requestSubscription({ subscription, variables: { id: this.props.id } }); }
        componentWillUnmount() { this.sub.dispose(); }
      }`,
    },
    {
      code: `class A extends Component {
        constructor(props) {
          super(props);
          this.subscribe = () => { this.sub = requestSubscription({ subscription }); };
        }
      }`,
    },
    {
      code: `class A extends Component {
        constructor(props) {
          super(props);
          this.handleOpen = function handleOpen() { requestSubscription({ subscription }); };
        }
      }`,
    },
    { code: 'class A { constructor() { this.sub = subscribe({ subscription }); } }' },
    // The helper is only called from a callback the constructor stores.
    { code: 'class A { constructor() { const open = () => requestSubscription(config); this.handleOpen = () => open(); } }' },
    // A method of a class declared in the constructor runs later.
    { code: 'class A { constructor() { this.B = class { m() { requestSubscription(config); } }; } }' },
    { code: 'const A = () => { useSubscription(config); return null; };' },
    { code: 'requestSubscription({ subscription });' },
  ],

  invalid: [
    {
      code: `class A extends Component {
        constructor(props) {
          super(props);
          this.sub = requestSubscription({ subscription, variables: { id: props.id } });
        }
      }`,
      errors: [{ messageId: 'subscriptionInConstructor' }],
    },
    {
      code: 'class A { constructor(p) { if (p.id) { this.sub = requestSubscription({ subscription }); } } }',
      errors: [{ messageId: 'subscriptionInConstructor' }],
    },
    {
      code: 'class A { constructor() { this.sub = relay.requestSubscription({ subscription }); } }',
      errors: [{ messageId: 'subscriptionInConstructor' }],
    },
    {
      // An IIFE runs at construction.
      code: 'class A { constructor() { this.sub = (() => requestSubscription(config))(); } }',
      errors: [{ messageId: 'subscriptionInConstructor' }],
    },
    {
      // A local helper the constructor calls runs at construction.
      code: 'class A { constructor() { function open() { return requestSubscription(config); } this.sub = open(); } }',
      errors: [{ messageId: 'subscriptionInConstructor' }],
    },
    {
      code: 'const A = class { constructor() { requestSubscription(a); requestSubscription(b); } };',
      errors: [{ messageId: 'subscriptionInConstructor' }, { messageId: 'subscriptionInConstructor' }],
    },
  ],
});
