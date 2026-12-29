## Tooltip

- Found in: product repository (OpenCTI), #18929
- @filigran/design-system version: 1.18.0
- Needed: a tooltip that stays closed when a mouse click sends focus to its trigger, either because a dialog, drawer, popover or menu closes and hands focus back, or because a dialog opens and focuses its first button; and that still opens on keyboard focus
- Meanwhile: the wrapper `components/common/tooltip/TooltipTrigger.tsx` (`FDS-WORKAROUND #106`). It cannot reach the tooltips the library draws inside its own components. In `RichTextField`, the Text color, Background color, Highlight, Link and Table buttons still keep their tooltip open, and entering full screen opens the Text style tooltip
- Tested change: the same guard inside the library's `TooltipTrigger`, applied to a local copy of the 1.18.0 build, with the product on the library's trigger

```tsx
const TooltipTrigger = React.forwardRef(({ className, asChild, onFocus, ...props }, ref) => (
  <TooltipPrimitive.Trigger
    // ref, asChild and className unchanged
    {...props}
    onFocus={(event) => {
      onFocus?.(event);
      // Radix skips its open-on-focus when the event is default-prevented
      if (event.target instanceof Element && event.target.matches(':focus:not(:focus-visible)')) event.preventDefault();
    }}
  />
));
```

Tooltip left open, mouse only, in Chromium:

| Case | 1.18.0 | With the change |
|---|---|---|
| Import data, dialog | yes | no |
| Bulk Delete, dialog | yes | no |
| Bulk Update, drawer | yes | no |
| Bulk Enrichment, drawer | yes | no |
| Graph More actions, menu | yes | no |
| `RichTextField` Text color, Background color, Highlight, popover | yes | no |
| `RichTextField` in full screen, Link and Table, popover | yes | no |
| `RichTextField` entering full screen, Text style tooltip | yes | no |

With the change, Tab to Import data and to bulk Delete still opens the tooltip, and so does Escape from their dialog.
