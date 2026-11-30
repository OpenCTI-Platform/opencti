import { RuleTester } from 'eslint';
import parser from '@typescript-eslint/parser';
import rule from '../../../lib/rules/no-subscription-effect-without-deps.ts';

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

ruleTester.run('no-subscription-effect-without-deps', rule, {
  valid: [
    {
      code: `useEffect(() => {
        const sub = requestSubscription({ subscription, variables: { id } });
        return () => sub.dispose();
      }, [id]);`,
    },
    { code: 'useEffect(() => { const sub = requestSubscription({ subscription }); return () => sub.dispose(); }, []);' },
    { code: 'React.useEffect(() => { const sub = requestSubscription({ subscription }); return () => sub.dispose(); }, [id]);' },
    { code: 'useEffect(() => { document.title = title; });' },
    { code: 'useEffect(subscribe);' },
    // The subscription belongs to the inner effect, which has its dependencies.
    { code: 'useEffect(() => { useEffect(() => { requestSubscription({ subscription }); }, [id]); });' },
    { code: 'const A = () => { useSubscription(config); return null; };' },
    // Deferred callbacks: the effect stores or registers them, it does not open the subscription.
    { code: 'useEffect(() => { subscribeRef.current = () => requestSubscription(config); });' },
    { code: 'useEffect(() => { const open = () => requestSubscription(config); button.addEventListener("click", open); });' },
    { code: 'useEffect(() => { function open() { requestSubscription(config); } bus.on("open", open); });' },
    { code: 'useEffect(() => { setTimeout(() => requestSubscription(config), 10); });' },
    { code: 'useEffect(() => () => { requestSubscription(config); });' },
    // The helper is only called from a deferred callback.
    { code: 'useEffect(() => { const open = () => requestSubscription(config); button.onclick = () => open(); });' },
    { code: 'useEffect(() => { function open() { requestSubscription(config); } setTimeout(() => { open(); }, 10); });' },
    // A helper that only calls itself never runs.
    { code: 'useEffect(() => { function open() { requestSubscription(config); open(); } });' },
  ],

  invalid: [
    {
      code: `useEffect(() => {
        const sub = requestSubscription({ subscription, variables: { id } });
        return () => sub.dispose();
      });`,
      errors: [{ messageId: 'subscriptionEffectWithoutDeps', data: { hook: 'useEffect' } }],
    },
    {
      code: 'React.useEffect(function subscribe() { const sub = requestSubscription({ subscription }); return () => sub.dispose(); });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps', data: { hook: 'useEffect' } }],
    },
    {
      code: 'useLayoutEffect(() => { const sub = requestSubscription({ subscription }); return () => sub.dispose(); });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps', data: { hook: 'useLayoutEffect' } }],
    },
    {
      code: 'useEffect(() => { if (id) { const open = () => relay.requestSubscription({ subscription }); open(); } });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      code: 'useEffect(() => { function open() { return requestSubscription(config); } const sub = open(); return () => sub.dispose(); });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      code: 'useEffect(() => { (() => { requestSubscription(config); })(); });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      // An explicit undefined or null is no dependency array either.
      code: 'useEffect(() => { const sub = requestSubscription(config); return () => sub.dispose(); }, undefined);',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      code: 'useEffect(() => { const sub = requestSubscription(config); return () => sub.dispose(); }, null);',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      // A helper called through another helper the effect calls.
      code: 'useEffect(() => { const open = () => requestSubscription(config); const run = () => open(); run(); });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
    {
      // One report per effect, whatever the number of subscriptions it opens.
      code: 'useEffect(() => { const a = requestSubscription(x); const b = requestSubscription(y); return () => { a.dispose(); b.dispose(); }; });',
      errors: [{ messageId: 'subscriptionEffectWithoutDeps' }],
    },
  ],
});
