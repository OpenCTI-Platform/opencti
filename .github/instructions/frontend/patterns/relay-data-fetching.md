# Data Fetching (Relay)

- Use **Fragment Colocation**: Define data requirements alongside components.
- **Naming Convention**: `ComponentName_propName`.
- **Usage**: Use `useFragment` for fragment components. For query roots, use `usePreloadedQuery`, `useLazyLoadQuery`, or the custom `usePreloadedPaginationFragment` hook (`src/utils/hooks/usePreloadedPaginationFragment.ts`) for paginated lists.
- **Store Updates**: Mutations must use `updater` functions (e.g., `insertNode` from `utils/store`) to update the Relay store immediately without refetching.
- Always run `yarn relay` after modifying GraphQL.

## Subscribe only while visible

A subscription costs the platform more than a query: the server keeps it open, and many entity subscriptions also record an edit context and publish an edit event when they start and when they end. Hold one only while the user sees what it updates.

- **Mount the component that subscribes only while it is visible.** A popover, a list row or a menu mounts its edition component behind the condition that opens it (`{open && <LabelEdition … open />}`), not with an `open` prop on an always-mounted component. A temporary drawer unmounts its own content when it closes, not the component around it that subscribed. The same goes for a `QueryRenderer` that only feeds the drawer.
- **Subscribe with `useSubscription`** and a config memoized on its variables (`useMemo(() => ({ subscription, variables: { id } }), [id])`). It disposes on unmount and follows a change of `id`.
- **With `requestSubscription`**, subscribe in a `useEffect` whose dependency array lists the variables, and dispose in its cleanup. Without a dependency array, the effect disposes and reopens the subscription on every render.
- **Never subscribe in a class `constructor`**: it runs before the component is mounted and never sees a change of props. Use `componentDidMount`, `componentDidUpdate` and `componentWillUnmount`, or convert the component to a function.

The lint rules `custom-rules/no-subscription-in-constructor` and `custom-rules/no-subscription-effect-without-deps` catch the last two. In development builds, the browser console warns when more than 10 subscriptions of one operation are active at the same time, which usually means a component that subscribes is mounted once per list row.
