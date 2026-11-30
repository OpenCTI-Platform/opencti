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
      code: 'const A = class { constructor() { requestSubscription(a); requestSubscription(b); } };',
      errors: [{ messageId: 'subscriptionInConstructor' }, { messageId: 'subscriptionInConstructor' }],
    },
  ],
});
