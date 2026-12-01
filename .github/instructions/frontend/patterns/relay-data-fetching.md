# Data Fetching (Relay)

- Use **Fragment Colocation**: Define data requirements alongside components.
- **Naming Convention**: `ComponentName_propName`.
- **Usage**: Use `useFragment` for fragment components. For query roots, use `usePreloadedQuery`, `useLazyLoadQuery`, or the custom `usePreloadedPaginationFragment` hook (`src/utils/hooks/usePreloadedPaginationFragment.ts`) for paginated lists.
- **Store Updates**: Mutations must use `updater` functions (e.g., `insertNode` from `utils/store`) to update the Relay store immediately without refetching.
- Always run `yarn relay` after modifying GraphQL.

## Subscribe only while visible

A subscription costs the platform more than a query: the server keeps it open, and many entity subscriptions also record an edit context and publish an edit event when they start and when they end. Hold one only while the user sees what it updates.

- **Mount the component that subscribes only while it is visible.** A popover, a list row or a menu mounts its edition component when its drawer opens, not as an always-mounted component with an `open` prop. A temporary drawer unmounts its own content when it closes, not the component around it that subscribed. The same goes for a `QueryRenderer` that only feeds the drawer.
- **Unmount it when the drawer has closed, not when it starts closing.** Keep two states: `open`, set to false on close, and `mounted`, set to false in the `Drawer`'s `onExited`, once its closing slide ends: `{mounted && <LabelEdition open={open} handleClose={close} onExited={unmount} />}`. Edition forms submit a field on blur, and a drawer closed with Escape still has the focus in that field: unmounting it on close loses the edit. Until `onExited`, the drawer moves the focus out, so the field submits first. `LabelPopover`, `KillChainPhasePopover` and `MarkingDefinitionPopover` follow this pattern.
- **Subscribe with `useSubscription`** and a config memoized on its variables (`useMemo(() => ({ subscription, variables: { id } }), [id])`). It disposes on unmount and follows a change of `id`.
- **With `requestSubscription`**, subscribe in a `useEffect` whose dependency array lists the variables, and dispose in its cleanup. Without a dependency array, the effect disposes and reopens the subscription on every render.
- **Never subscribe in a class `constructor`**: it runs before the component is mounted and never sees a change of props. Use `componentDidMount`, `componentDidUpdate` and `componentWillUnmount`, or convert the component to a function.

The lint rules `custom-rules/no-subscription-in-constructor` and `custom-rules/no-subscription-effect-without-deps` catch the last two. In development builds, the browser console warns when more than 10 subscriptions of one operation are active at the same time, which usually means a component that subscribes is mounted once per list row.
