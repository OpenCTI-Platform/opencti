# Library feedback — OpenCTI → filigran-design-system

Ledger of the workarounds the code carries while consuming
`@filigran/design-system` in this product. It is not a reporting channel: a gap
is reported through a *Component gap* issue on the design-system repository
(label `consumer:gap`), and the entry links that issue. Nothing here is fixed
library-side: per the migration contract a missing or awkward library
capability is reported, never forked or worked around inside the library. Each
entry states what the product needed, what the library offers today, what the
product did instead, and its gap issue (entries written before the issue
channel state the concrete ask instead).

Every workaround in the code is reduced to a single `FDS-WORKAROUND #N` marker
naming its removal condition and pointing here by entry number, so the two
cannot drift apart. The full rationale, the code shape and the removal test
live in the entry, not in the source — one place to read, one place to update.

Raised during: the navigation pilot (replacing `LeftBar.jsx` with `Navbar`),
library pin `56f7e59823cae7d815a451206e3cb4cb1d31022d`, then re-checked at
pin `486cec92c3abf006997ac269d34ff0fcc23f178f` (2026-08-06), at pin
`5960966216533f620393a2174213c666f57af7dd` (2026-08-11, the token pass) and at
pin `23e082608838ab3c312186df9aae7bd0b4e0e81f` (2026-08-30, the weekend status
pass — lib PRs #188 to #194).

Closed so far: entries 5 and 12, both at the 2026-08-11 pin. Every other entry
was re-checked against that pin's source and its removal condition is still
unmet — the compensations stay, with the reason stated in each entry.

**A library fix does not close an entry — the removal test does.** Recorded here
because the 2026-08-30 pass found the distinction doing real work: several
entries are now UNBLOCKED library-side (the capability shipped and is in the
pin) while their site still carries its `FDS-WORKAROUND #N` marker, so the
compensation is still in the code and the entry is still open. Those entries
carry an **UNBLOCKED** line naming the library PR and the marker that is still
live. An entry moves to CLOSED only when its own removal test passes against a
named pin.

---

## 1. `Navbar` has no accent colour hook

**Needed.** OpenCTI lets a platform administrator set `theme_primary` in the
database, per theme. The selected navigation row has always been painted with
that colour, and inside a draft the whole rail switches its accent to the
warning colour to signal the draft context. Both are user-visible product
behaviour, not decoration.

**Today.** `NavbarItem` paints its `aria-current="page"` state from the fixed
brand token `--color-filigran-brand-primary`: a left border in that colour, and
a row tint derived from it through
`color-mix(in srgb, var(--color-filigran-brand-primary) 10%, transparent)`.
There is no prop, no CSS-variable contract and no documented override.

**Consequence.** The product sets that custom property inline on the `<nav>`
element, which recolours both utilities at once through the cascade. The colour
is resolved in the data component (`accentColor` in
`opencti-front/src/private/components/nav/NavBar.tsx`: `theme.palette.primary.main`,
or the warning colour when `draftContext` is set) and applied by the view
through `navStyle` — which additionally has to re-derive the tint token, see
entry 6. The workaround is one line, but it depends on a private token name: if
the library renames it, nothing breaks at build or at runtime — the accent
silently falls back to Filigran blue and the administrator's `theme_primary` is
lost. That is why `NavBar.test.tsx` carries a guard that reads the installed
`dist/index.css` and fails if no `aria-current=page` rule references the token
any more.

**Ask.** An `accent` (or `accentColor`) prop on `Navbar`, applied to the
selected-row border and tint, so a product with a themeable primary colour does
not have to reach for an internal token name.

**Removal test.** At a pin where that prop exists: delete the `accentColor`
block in `NavBar.tsx`, pass the same value to the prop, and confirm
`NavBar.test.tsx` still passes — it asserts the resolved accent, not the
mechanism.

---

## 2. `asChild` and the icon props are mutually exclusive, and both are required

**Needed.** Two things at once, both non-negotiable here:

- Navigation rows must be real anchors. Users Ctrl/Cmd-click and middle-click
  them; a button with an `onClick` is a functional regression.
- OpenCTI has a real user preference, `submenu_show_icons`, which hides the
  icons of submenu rows. `NavbarSubmenuItem` exposes exactly the matching
  `showIcon` prop, and `Navbar` exposes `submenuShowIcons` — a genuinely good
  fit, and one of the reasons this migration looked cheap.

**Today.** Real anchors are only reachable through `asChild`, and `asChild`
makes `icon` and `showIcon` no-ops (Radix's `Slot` cannot inject elements
inside an arbitrary child). So the product can have real links or the library's
icon handling, never both.

**Consequence.** `NavBar.tsx` composes the icon into its own `<Link>` in
`renderSubItem` and re-implements the `submenu_show_icons` gate product-side
(`{submenuShowIcons && sub.icon}`), while still passing `submenuShowIcons` to
`Navbar` so the ambient context stays correct — and so this composition can be
deleted unchanged the day the library can inject an icon into a slotted child.
The prop the product was supposed to consume is inert on every row it renders.

**Ask.** Either give `NavbarItem` / `NavbarSubmenuItem` `href` / `to` props so a
link row stays library-owned (this is OpenAEV's entry 1, still open at this
pin), or make `asChild` compose rather than replace — for instance by slotting
onto a wrapper and keeping the icon/label spans library-rendered.

**Removal test.** At a pin where a link row keeps its icon handling: drop the
`submenuShowIcons &&` guard and the composed `<span>` in `renderSubItem`, pass
`icon` / `showIcon` to `NavbarSubmenuItem`, and confirm the
"hides submenu icons when the user preference is off" test still passes.

---

## 3. The collapse toggle's label is hardcoded English

**Needed.** OpenCTI ships nine locales. Every string the user can read is
translated, and the platform is used in non-English deployments.

**Today.** `Navbar` renders its own collapse toggle as the last row, with the
literal label `"Expand"` / `"Collapse"`. There is no prop to override it and no
localisation hook. The label is the row's accessible name, so it is what a
screen reader announces and what an end-to-end test has to match.

**Consequence.** Two user-visible English strings in an otherwise fully
localised interface, and an end-to-end page object anchored on English copy in
a suite that otherwise never is.

**Ask.** A `collapseLabel` / `expandLabel` pair on `Navbar` (or a single
`labels` object covering every string the component renders itself).

**Removal test.** At a pin where the props exist: pass
`t_i18n('Collapse') / t_i18n('Expand')` from `NavBar.tsx` and update
`leftBar.pageModel.ts` to match; nothing else changes.

---

## 4. A collapsed submenu parent navigates with a full page reload

**Needed.** In the previous rail, clicking a submenu parent while the rail was
collapsed navigated to that section — a client-side navigation, like every
other navigation in the application.

**Today.** `NavbarSubmenu` accepts `to`, and while collapsed it renders the
trigger as a bare `<a href={to}>`. That is the right element, but it is not the
router's `Link`, and `NavbarSubmenu` has no `asChild` escape hatch on its
trigger.

**Consequence.** This one navigation path reloads the whole single-page
application: the Relay store, the user context and every cached query are
rebuilt. The destination is correct, so it is not a defect a reviewer would
catch — only a user notices the pause. Recorded, and asserted as-is in
`NavBar.test.tsx` so the day it changes, the test says so.

**Ask.** Either an `asChild` (or `linkComponent`) escape hatch on the
`NavbarSubmenu` trigger, or a router-agnostic `onNavigate` callback the product
can wire to its own navigation.

**Removal test.** At a pin where the trigger can be a router `Link`: the
collapsed-parent test asserts `href` and the element being an anchor, both of
which a router `Link` also satisfies — so it passes unchanged, and the full
reload disappears.

---

## 5. Floating surfaces are portalled below the product's app bar — ✅ CLOSED at pin `5960966` (2026-08-11)

**Fixed by library PR #96** (`feat(overlay): let a host control overlay stacking
with --fds-z-overlay`), which routes all six floating surfaces — the Dialog panel
and its scrim, `TooltipContent`, `SelectContent`, `Menu`'s shared panel and the
`NavbarSubmenu` flyout — through `var(--fds-z-overlay, 50)`. Radix then
propagates the *resolved* value onto the wrapper's inline style on its own,
which is what puts it back within a host's reach.

**Compensation retired.** The `body > [data-radix-popper-content-wrapper] {
z-index: 1300 !important }` rule is gone from
`opencti-front/src/static/css/design-system-host.css`, replaced by a plain
`:root { --fds-z-overlay: 1300 }` — same level, no `!important`, no dependence
on a Radix-internal attribute selector. The value is unchanged, so this is
iso-functional with what it replaces.

The history below is kept as the record of why the rule existed.

---


**Needed.** Submenu flyouts and tooltips from the collapsed rail must render
above the top bar.

**Today.** The library portals them to `document.body` with `z-50`, and Radix
copies that value *inline* onto the `[data-radix-popper-content-wrapper]` it
appends to `<body>`. OpenCTI's top bar sits at MUI's `theme.zIndex.drawer - 1`,
i.e. 1199, so every library menu, flyout and tooltip paints underneath it.

**Consequence.** One host rule in
`opencti-front/src/static/css/design-system-host.css` raises the portalled
wrapper above the app bar:

```css
body > [data-radix-popper-content-wrapper] { z-index: 1300 !important; }
```

1300 is MUI's own `zIndex.modal` — the level the MUI popovers being replaced
already used, so this is iso-functional with the rail it succeeds rather than a
new stacking choice. `!important` is not stylistic: the value Radix writes is
inline, and an inline declaration cannot be overridden by a normal rule.

**Ask.** Either a documented, overridable z-index token for portalled surfaces
(the concrete ask is a `--fds-z-overlay` custom property, so a host can set it
once on `:root`), or a `container` prop so the product can portal them into its
own stacking context.

**Removal test.** At a pin exposing a stacking hook: delete the host rule, set
the variable on `:root`, then open a collapsed-rail submenu flyout over the top
bar in both themes and confirm the wrapper computes above 1199:

```js
[...document.querySelectorAll('body > [data-radix-popper-content-wrapper]')]
  .map((w) => getComputedStyle(w).zIndex) // must be > 1199
```

---

## 6. Tokens derived from the brand colour cannot be overridden by a consumer

**Needed.** A product with an administrator-configurable accent must be able to
recolour the whole selected-row treatment, not part of it.

**Today.** `--color-filigran-brand-primary` can be overridden on a subtree, but
the tint the selected row is filled with comes from
`--color-filigran-brand-primary-transparency`, which the stylesheet declares on
`:root` as `color-mix(in srgb, var(--color-filigran-brand-primary) 10%,
transparent)`. Custom properties are substituted where they are *declared*, so
that derived token is frozen against the root brand colour: an override on the
`<nav>` moves the left border and leaves the fill Filigran blue.

**Consequence.** `NavBar.tsx` re-derives both `-transparency` and
`-transparency-50` inline in `navStyle`, duplicating the library's own formula:

```ts
navStyle['--color-filigran-brand-primary'] = accentColor;
navStyle['--color-filigran-brand-primary-transparency'] = `color-mix(in srgb, ${accentColor} 10%, transparent)`;
navStyle['--color-filigran-brand-primary-transparency-50'] = `color-mix(in srgb, ${accentColor} 50%, transparent)`;
```

The observed symptom without the last two lines: under a custom accent the left
border followed the custom colour while the row tint stayed Filigran blue — a
half-applied accent, which reads as a rendering bug rather than a missing
feature. If the ratio changes in the library, the product silently disagrees
with it; that drift is what the token-name guard in `NavBar.test.tsx` watches.

**Ask.** Either declare the derived tokens with the same scope as the base one
(so a subtree override cascades into them), or expose the accent as a prop on
`Navbar` — which would remove this entry and entry 1 together.

**Removal test.** Delete the two derived-token lines from `navStyle`; the
selected row of a rail rendered under a custom accent must still be tinted with
that accent, asserted by the "overrides every custom property the installed
library resolves for the selected row" test in `NavBar.test.tsx`.

---

## 7. `asChild` rows must re-implement the row body, including the collapsed label

**Needed.** A row that is a real anchor (for Ctrl-click and "open in new tab")
should still render like a library row.

**Today.** `asChild` replaces the library's `<button>` with the consumer's
element, so besides the `icon`/`showIcon` props of entry 2, the internal body —
the icon wrapper, and the label span the library switches to `sr-only` while
the rail is collapsed, showing its tooltip instead — is not rendered either. A
consumer that simply puts an icon and a label inside its anchor gets labels
overflowing a 48px rail; a consumer that drops the label instead loses the
accessible name the collapsed rail is navigated by.

**Consequence.** `NavBar.tsx` reproduces the library's own body markup and its
`sr-only` switch verbatim, in `renderRowBody`:

```tsx
<span className="inline-flex shrink-0" aria-hidden="true">{icon}</span>
<span className={collapsed ? 'sr-only' : 'flex-1 truncate text-left'}>{label}</span>
```

Hiding the label rather than dropping it is the whole point: it is what keeps
the collapsed rail navigable by screen reader and keeps the e2e page object's
name lookups working. This couples the product to internal utility class names.

**Ask.** Either a `render`/`asChild` variant that keeps the library body and
only swaps the outer element, or an exported `NavbarItemBody` the consumer can
place inside its own anchor.

**Removal test.** At such a pin, replace `renderRowBody` with the library
element; the collapsed-rail tests asserting `role=link` with the exact
accessible name must still pass.

---

## 8. `Navbar` does not defend its own width in a flex host

**Needed.** The rail must occupy exactly the width it advertises, since the
product positions seven floating toolbars against that number.

**Today.** The `<nav>` carries `w-12` / `w-45` but no `shrink-0`. The private
layout is a flex row whose main region is content-sized, so the row overflows
and the browser shrinks every shrinkable item. The MUI Drawer this rail replaces
was immune because MUI ships `flex: 0 0 auto` on the Drawer root — which is why
the defect appears only on migration. Dropped into that same flex row, the
library `<nav>` shrank from 48px to 22px, silently invalidating every offset
computed from the constants.

**Consequence.** One host rule (`.app-navbar { flex: 0 0 auto }`) in
`opencti-front/src/static/css/design-system-host.css`. Silent is the operative
word: nothing throws, and the only visible symptom is that the seven floating
toolbars aligned on `SMALL_BAR_WIDTH` / `OPEN_BAR_WIDTH` sit at the wrong
offset.

**Ask.** Add `shrink-0` to the `<nav>`'s own class list, as the library already
does on the rows inside it.

**Removal test.** At a pin where the library adds `shrink-0` to the `<nav>`,
delete the host rule, then measure the running rail at a 1500px viewport:

```js
document.querySelector('nav.app-navbar').getBoundingClientRect().width
```

must be 48 collapsed and 180 expanded.

---

## 9. The same submenu entry answers to two different roles

**Needed.** End-to-end tests must anchor on what the component emits. A stable
anchor requires the same item to keep the same role whatever the rail state.

**Today.** A submenu child is a real anchor in both states, but its exposed
role is not the same: expanded, inside the accordion panel, it is a `link`;
collapsed, inside the portalled flyout, Radix's `DropdownMenu` overrides it to
`menuitem`. The parent row is a `button` when expanded and an `a` — carrying
`aria-expanded` all the same — when collapsed.

**Consequence.** `leftBar.pageModel.ts` carries two lookup strategies and can
only tell the states apart by the parent's role, not by `aria-expanded`.

**Ask.** Keep navigable submenu entries as `link` in the flyout too (Radix
allows opting out of the menu semantics), or document the role matrix so
consumers can anchor tests on it deliberately.

**Removal test.** At such a pin, use `getByRole('link', …)` in the collapsed
branch of `clickOnMenu`; `dashboard.spec.ts` must still pass.

---

## 10. Accordion state and hover flyout state share one controlled prop

**Needed.** A product needs to persist which submenus the user left open —
OpenCTI stores that in `localStorage` — so it controls `open`/`onOpenChange` on
`NavbarSubmenu`. The same props must not also drive transient hover behaviour.

**Today.** `NavbarSubmenu` resolves `isOpen = open ?? uncontrolledOpen` for both
of its two very different modes: expanded, `open` is the accordion's persisted
state; collapsed, the very same `open` is what shows or hides the hover flyout.
Leaving a row schedules `setOpen(false)` after `HOVER_CLOSE_DELAY_MS` (150 ms);
when the pointer has already reached the next row, that late callback and the
next row's `true` both resolve against the same state snapshot, so the last one
wins.

**Consequence.** Controlling the prop makes the collapsed rail unusable: the
first hovered submenu opens, every later one opens and closes immediately —
because the late `false` and the next row's `true` resolve against the same
snapshot and the last one wins, closing the flyout that just opened. It also
wrote hover into the persisted menu state, which merely *pointing at* a row
never did before: simply sweeping the pointer down a collapsed rail rewrote
what the user would find open on next login. The product now binds the pair
only while expanded, and lets the library own the collapsed flyout:

```tsx
open={collapsed ? undefined : openSubmenus.includes(item.id)}
onOpenChange={collapsed ? undefined : (open) => onSubmenuOpenChange(item.id, open)}
```

The trade-off is deliberate and worth stating: the persisted state is ignored
in the collapsed rail, which is acceptable because a flyout is transient by
nature, whereas an unusable rail is not.

**Ask.** Separate the two states: keep `open`/`onOpenChange` for the accordion
and expose the flyout through its own prop (or keep the flyout uncontrolled by
construction), so a consumer can persist accordion state without breaking hover.

**Removal test.** Pass `open`/`onOpenChange` unconditionally in `NavBar.tsx`,
collapse the rail, then hover three submenu rows in a row: each flyout must open
and stay open while the pointer is on its row, and `localStorage.selectedMenu`
must be unchanged.

---

## 11. The rail is laid out in flow and sized by percentage

**Needed.** A left rail is expected to hold the full height of its shell and to
stay put while the content scrolls. Both products replace a fixed-position
drawer with the library `Navbar`.

**Today.** The library's `<nav>` participates in normal flow and sizes itself
with `h-full`, a percentage that only resolves against a parent with a definite
height. In an app shell whose height comes from its content — OpenCTI's — the
rail ends up shorter than the viewport and scrolls away with the page.

**Consequence.** Every host has to restore the two properties itself. Measured
in OpenCTI before the fix: the rail rendered 776px tall in an 800px viewport and
scrolled away with the page, where the MUI Drawer it replaces was
fixed-positioned and full height — so this is a functional regression, not a
styling preference. Both pilots landed on the same inline geometry, applied to
the `<nav>` via `style` in
`opencti-front/src/private/components/nav/NavBar.tsx` (`navStyle`):

```ts
position: 'sticky',
top: topOffset,                                        // banners at the top
alignSelf: 'flex-start',
height: `calc(100dvh - ${topOffset} - ${bottomOffset})`,
```

The OpenAEV pilot solved it identically, in
`openaev-front/src/components/common/menu/navbar/AppNavbar.tsx` — the reference
implementation to read before touching this. Note the division of labour:
`flex-shrink` is *not* part of this block, it is supplied by the host stylesheet
and tracked separately as entry 8, so the two can be retired independently.
This is arguably the host's responsibility, so it is filed as an observation
rather than a defect — but two out of two consumers hit it, which is the point.

**Ask.** Either document the layout contract the `<nav>` expects from its host
(definite-height parent), or let the component take the height it is given
(`min-h-0` + `self-stretch` on the `<nav>`, or an opt-in sticky mode).

**Removal test.** Delete the `navStyle` geometry block in `NavBar.tsx`; at a
1500×800 viewport the rail must still measure the full viewport height and keep
its position while an inner container scrolls.

---

## 12. The pointer-cursor fix stopped at `NavbarItem` and left `ProductSwitcher` behind — ✅ CLOSED at pin `5960966` (2026-08-11)

**Fixed by library PR #94** (`fix(cursor): declare the pointer cursor on the
shared interactive layers`), which took the generalisation this entry asked for
rather than repeating the per-component fix: the cursor now lives on
`buttonVariants`, `iconButtonVariants`, `TabsTrigger`, `SelectTrigger` and
`Switch`'s control root. `iconButtonVariants` alone settles `ProductSwitcher`'s
24×24 trigger, and with it Dialog's close button, SearchField's action slot,
Input's end icon, Menu's triggers and Chip's delete button.

**Nothing to retire.** This pilot deliberately filed the gap instead of writing
a host rule, so closing it removes no product code — which is the whole point of
having filed it that way.

The history below is kept as the record of what was measured when it was open.

---


**Found at pin `486cec92c3abf006997ac269d34ff0fcc23f178f`,** re-checking the rail
after library PR #84 (`fix(navbar-item): give button-rendered rail rows the
pointer cursor`) landed.

**Needed.** Every interactive row of the rail should show the hand cursor. The
MUI navigation this pilot replaces did, on all of them, and the loss is visible
on first use.

**Today.** PR #84 declares `cursor-pointer` once on `NavbarItem`'s shared row
class, which fixes both of that component's render paths. Measured in the
running platform, that took OpenCTI's rail from 0/14 to 13/14 button-rendered
rows carrying `cursor: pointer` — collapsed, 1/1. The remaining row is the
`ProductSwitcher` trigger, which is a sibling component and therefore not a
`NavbarItem`: it renders its own `<button>`, declares no cursor, and still
resolves to `cursor: default`.

**Consequence.** The rail is inconsistent again, in exactly the way PR #84 set
out to end — one arrow cursor among fourteen hands, at the top of the rail where
it is most visible. No product compensation was added: this pilot files it
rather than papering over it, because a host-side rule would hide the gap from
every other consumer.

**Ask.** Declare the same `cursor-pointer` on `ProductSwitcher`'s trigger. More
generally, PR #84's own reasoning ("a browser gives `<a href>` a hand cursor for
free and gives `<button>` nothing") applies to every button the library renders,
not only to rail rows — the fix is worth generalising rather than repeating.

**Removal test.** At a pin where it is fixed: open the expanded rail in the
running platform and read the computed `cursor` of every `<a>` and `<button>`
inside `nav.app-navbar`; all of them must be `pointer`, with no exception for
the switcher.

---

Entries 13–20 were raised by the Header pilot (admin top bar), at pin
`5960966216533f620393a2174213c666f57af7dd`. Several restate what the OpenAEV
Header pilot already filed; where they do, its entry number is given so the
library sees two consumers, not one.

---

## 13. `IconButton` renders a hard `<button>` and accepts no `asChild`

**Needed.** Two bar controls (Triggers, Notifications) are genuine routes. As
buttons with an `onClick` they would lose middle-click, ⌘/Ctrl-click, "copy link
address" and the status-bar preview — a behavioural loss.

**Today.** `IconButton` hard-renders `<button>` with no `asChild`, while
`Button` has one.

**Consequence.** `TopBarIconLink.tsx` applies `iconButtonVariants` to a router
`Link`, re-implementing the component's DOM contract (the `aria-hidden` glyph
wrapper) by hand. Same technique as OpenAEV's entry 21.

**Ask.** Give `IconButton` the `asChild` `Button` already has.

**Removal test.** Delete `TopBarIconLink.tsx`, wrap `<Link>` in
`<IconButton asChild>`; the icon-link tests stay green.

---

## 14. `Header` ships no positioning, so every product re-invents it

**Needed.** A top bar fixed to the viewport, offset by the navigation rail and
by up to three stacked banners.

**Today.** `Header` is laid out in flow and never sticky, by design.

**Consequence.** The product supplies `position: fixed`, `top`, `left`, `right`
and `z-index` inline, and `fullWidth={false}` with them. Same as OpenAEV's
entry 20 — two consumers out of two.

**Ask.** Either document the positioning contract, or an opt-in fixed mode.

**Removal test.** Delete the inline block; the bar must stay fixed, flush with
the rail, under the banners.

---

## 15. A themeable surface has no supported hook for a product-driven colour

**Needed.** OpenCTI administrators set `theme_background` per theme; it paints
the top bar's gradient. Adopting `Header` as-is would drop that.

**Today.** The glass layer reads `--gradient-default`, a token assembled at
`:root`. Overriding its stops at `:root` would repaint every other library
surface — the Navbar included — while still failing to repaint a gradient
already assembled there.

**Consequence.** The product re-declares the whole assembled gradient on the bar
element. Same ask as OpenAEV's entry 17.

**Ask.** A documented per-surface background hook.

**Removal test.** Replace the re-declaration with the supported hook; a custom
`theme_background` must still paint the bar and nothing else.

---

## 16. Layered utilities lose to the host's unlayered CSS

**Needed.** The selected icon link must carry the same background `IconButton`
paints for `active`.

**Today.** The library's utilities are layered; a class added on the same
element by a product that composes by hand loses to unlayered host CSS.

**Consequence.** `TopBarIconLink` sets the background inline, from the library's
own token rather than a literal. Same failure mode as OpenAEV's entry 24.

**Ask.** Document the layer contract consumers must respect.

**Removal test.** Move the background back to a class; the active link must stay
tinted.

---

## 17. `HeaderGroup`'s `grow` caps below this bar's ceiling

**Needed.** A search window of 200–500px.

**Today.** `grow` caps at 400px; `grow="unbounded"` removes the cap entirely.

**Consequence.** The product uses `grow="unbounded"` and declares the window on
the group it owns. Same as OpenAEV's entry 18.

**Ask.** Let `grow` take the cap as a value.

**Removal test.** Replace the inline window with the prop; measured width must
stay 200–500px.

---

## 18. No general-purpose separator

**Needed.** A rule between the AI actions and the platform actions.

**Today.** `NavbarSeparator`, `MenuSeparator` and `SelectSeparator` are each
bound to their own component.

**Consequence.** A `div role="separator"` painted from the library's border
token. Same as OpenAEV's entry 22.

**Ask.** A standalone `Separator`.

**Removal test.** Replace the div with the component; the rule keeps its
geometry and colour.

---

## 19. No `Badge` — ✅ CLOSED at pin `8798cbb` (2026-08-13)

**Shipped by library PR #114.** The bar's unread marker is now the library
`Badge`: `content` carries the total, `dot` renders the reduced form ("there is
something, do not show how much"), and `invisible` unmounts it when nothing is
unread — the same three behaviours the MUI badge provided.

Measured after: zero `MuiBadge-` elements remain in the bar, and with nothing
unread the badge is not mounted at all, so no empty node is left behind.
`TopBar.libraryOnly.test.ts` now names `MuiBadge-` among the classes the bar
must not carry, so a regression fails the suite rather than a review.

The history below is kept as the record of what was missing.

---

### Original report — No `Badge`

**Needed.** The unread dot on the notifications control.

**Today.** The library ships no badge.

**Consequence.** MUI's `Badge` wraps the glyph inside the library-styled link.
Named in OpenAEV's entry 22 as a gap worth sizing.

**Ask.** A `Badge`, dot and count variants. Understood to be in progress.

**Removal test.** Swap MUI's `Badge` for the library's; the dot must keep its
position and its `invisible` behaviour.

---

## 20. `SearchField` has no busy state and no themeable leading icon

**Needed.** While a natural-language query runs, the field must show it is
working; and when NLQ mode is on, the leading magnifier is tinted with the AI
colour so the mode is visible at the field itself.

**Today.** `SearchField` renders its own magnifier and clear cross and exposes
neither a busy state nor a hook for the leading icon's colour. `searchOption` is
a trailing slot for actions, not a status area.

**Consequence.** Adopting `SearchField` for the top bar dropped three
affordances the product had: an animated gradient border while NLQ is active,
the AI-tinted magnifier, and an inline loader inside the field. The loader now
sits beside the field; the other two are gone. The NLQ mode remains readable
from the toggle's own selected state.

**Ask.** A `busy`/`loading` state, and a documented way to colour the leading
icon.

**Removal test.** Pass the busy state and the icon colour; the loader returns
inside the field and the magnifier tints with NLQ on.

---

## 21. The bar's EE marker is decorative — a recorded decision, not a gap

**Decision (Sandy, 2026-08-12).** In the top bar the "EE" marker is information,
not a control: the surrounding "Ask Ariane" button owns the click and opens the
dialog, and the chip only signals that the feature belongs to the enterprise
pack. It is therefore rendered without `onClick`.

**Why it is also the only valid shape here.** `Chip` renders a `<button>` as
soon as `onClick` is present, and nesting that inside the Ask Ariane button
would be invalid. The decision and the constraint agree, so nothing is being
worked around.

**Elsewhere.** The 26 other `EEChip` call sites keep the legacy marker and its
click, which opens the enterprise-edition dialog. Converting them is its own
change.

**Settled at pin `7e7b417`.** The `tone` axis is gone; the marker is
`severity="ee"` and was re-checkpointed on the three themes, at rest and on
hover. The 8px between the label and the chip is now carried entirely by the
chip's own margin: the library button lays its label out as a bare text node,
so no flex gap falls between the two — measured, not assumed.

---

## 22. `Menu` shows its focus ring on hover — ✅ CLOSED at pin `990810f` (2026-08-12)

**Fixed by library PR #110** (`fix(menu): keep the keyboard focus ring off rows
the pointer highlights`). Measured after the bump: hovering an item still gives
it DOM focus and `:focus-visible` — that is Radix's own semantics — but the
ring now resolves fully transparent (`rgba(0, 0, 0, 0) 0px 0px 0px 0px`), so
only the hover background paints. The keyboard affordance is unaffected.

The history below is kept as the record of what was measured when it was open.

---

### Original report — `Menu` shows its focus ring on hover

**Found at pin `5960966`.** Reported from the running product.

**What happens.** Moving the pointer over a `MenuItem` gives it real DOM focus:
measured `document.activeElement === item`, `:focus-visible` matches, and
`data-highlighted` is set. The library's own `focus-visible:ring-2`,
`focus-visible:ring-offset-2` and `ring-focus` classes therefore fire, painting
the brand-blue ring — the keyboard affordance — under the mouse.

**Scope.** Not specific to link items: reproduced on a plain `<div>` item
(Feedback) as well as on `asChild` anchors. The product passes only `asChild`
and `onSelect`, so nothing product-side is involved.

**Ask.** Separate the hover treatment from the focus ring, so the ring stays a
keyboard affordance.

**Removal test.** Hover a `MenuItem` with the mouse: no focus ring; reach the
same item with the keyboard: ring present.

---

## 23. ~~`ProductSwitcher` truncates product names~~ — WITHDRAWN, it was ours

**Filed in error, 2026-08-12.** This entry blamed the library's panel geometry.
It was the product: `NavBar.tsx` passed `width={126}` — the trigger slot's width
— to the two *option* logos, whose slot is 100px. The images overflowed their
slot by 26px and were clipped, which read as truncated wording.

**Fixed product-side**, on the OpenAEV pilot's own model
(`LeftBarHeader.tsx`): `style={{ width: '100%', height: 'auto', objectFit:
'contain' }}`. Measured in the running product — before: both logos 126px in a
100px slot, 26px overflow, clipped. After: both 100px in a 100px slot, no
overflow, aspect preserved, "OpenAEV" and "XTM Hub" fully legible.

The trigger's own logo keeps `width={126}`: its slot is that wide, and it is
correct.

**Lesson for the next entry.** The measurement that misled me was reading the
label span's width and the `shrink-0` logo slot, and concluding the library
sized them wrongly. It did not: the product oversized the image inside them. A
gap should be filed against the library only after checking what the product
passes in.

---

## 24. No segmented control, so the bar's mode toggles stay MUI

**Last measured at pin `35a4768`:** `ToggleButtonGroup`, `ToggleButton` and the
`ButtonBase` they render are the only non-glyph MUI left in the bar — and they
now block a second conversion as well.

**It also blocks the NLQ dropdown.** That menu has a library equivalent
(`Menu`/`MenuItem`/`MenuSeparator`), but its trigger does not: the caret is a
`<span>` *inside* a `ToggleButton`, and the menu anchors to it. A Radix
`MenuTrigger asChild` would have to clone onto a non-focusable span, and
without `asChild` it renders a `<button>` inside the `ToggleButton`'s own
button. Both are wrong, so the menu stays MUI until the group does not.

**Measured values, so the component can be specified** (dark theme, bar
running):

| | |
|---|---|
| Group | 84 × 36 px, `role="group"`, radius 4px, transparent background |
| Segments | 2 × 36 × 36 px, padding 0, radius 4px, 18px glyph |
| Gap between segments | 6px |
| Selected | background `rgba(66,202,255,0.25)`, glyph `rgb(255,255,255)` |
| Unselected | transparent background, glyph `rgb(66,202,255)` |
| Semantics | `aria-pressed` true/false, **one tab stop per segment** — no roving focus |
| Third segment | appears for natural-language search when XTM One is configured |

The tab-stop behaviour is worth a decision rather than a copy: the MUI group
gives each segment its own tab stop, where a segmented control usually carries
one stop for the group and arrow keys between segments.

**Needed.** The bar exposes two mutually exclusive search modes — advanced
search and bulk search — as a segmented pair, and a third segment appears for
natural-language search when XTM One is configured. Selection is exclusive,
each segment is a toggle rather than an action, and the group is one tab stop
with arrow-key movement between segments.

**Today.** The library ships `Button`, `IconButton` and `Chip`; none of them
carries selected state as a group. The pilot therefore leaves
`ToggleButtonGroup` + `ToggleButton` on MUI. They are the last rendered MUI
components in the bar, and the reason `TopBar.libraryOnly.test.ts` asserts a
named survivor list rather than zero MUI.

**Asked.** A grouped, single-select control — the segments themselves can be
the existing `IconButton`, what is missing is the group that owns exclusivity,
roving focus and the selected style.

### The `Popover` that comes with it

**Exempted by Sandy, 2026-08-13, with this entry.** No product line imports a
`Popover`: it reaches the page because MUI draws the exempted menu with one
(`MenuRoot = styled(Popover)` in `@mui/material`). The library exports none
either — checked on the installed build at pin `35a4768`, not inferred from a
changelog: `Popover` is absent from `dist/index.d.ts`, while the Radix
dependency it would be built on is already there. Sandy still has to design it.

**Retired by** the same event as the rest of this entry: a library segmented
control removes the menu's MUI trigger, and the library's own floating layer
replaces the popover under it. `TopBar.libraryOnly.test.ts` names `Popover` in
`EXEMPTED` so that importing one directly stays a declared, dated exemption
rather than a new arrival.

**Second consumer, 2026-10-04:** the graph toolbar (`GraphToolbar.tsx`) folds its
creation and removal tools into one button on a narrow graph and opens them in
a MUI `Popover`. It needs `keepMounted`: the tools own their creation dialogs
(the relationship drawn with the right button included), which must open while
the popover is closed. A library popover will have to offer the same
keep-mounted behaviour to replace it.

**Third consumer, 2026-11-20:** the investigation matrix view (TTP analyzer 3)
will open its linked-entity and frequency filters in a non-modal floating panel
anchored to a toolbar button. Until the library has a popover, that panel is a
MUI `Popover` too. It must not trap focus, and the keys typed in its fields must
not reach the toolbar's roving focus.

**Built, 2026-12-02:** the toolbar shell's `panel` action kind
(`components/graph/components/ToolbarPanelItem.tsx`, used by the shared
`ToolbarShell`) opens the panel in a MUI `Popover` anchored above its button,
with `disableEnforceFocus` and `disableScrollLock`; the linked-entity filter of
the matrix (`MatrixLinkedEntityPanel.tsx`) is its first panel. A library popover
replacing it must offer what this one needed: an anchor read through a function
(the button is redrawn when its badge appears), Escape left to a field that
handles it first (a `Combobox` closing its list marks the key as handled), and
no focus trap, since the `Combobox` list is portalled outside the panel. MUI
still hides the rest of the page from assistive technologies while it is open
(`ModalManager` has no opt-out in MUI 9): a library popover should not.

**Second panel, 2026-12-02:** the frequency filter of the matrix
(`MatrixFrequencyPanel.tsx`: a library `Slider` and a number `Input`) opens in
the same `Popover`.

**Not exempted, and now closed:** `Stack` and `Box` were still inside the NLQ
toggle — MUI layout, not the control. Replaced by plain elements at the same
geometry (4px caret margin and padding, unchanged 1px divider). The guard reads
`SearchInput.jsx` by symbol from now on, so either one coming back fails
instead of passing under an exemption written for named components.

---

## 25. The gradient-text recipe breaks on any nested component — ✅ CLOSED at pin `7e7b417`

**Where it bit.** `variant="ia"` paints its label with
`background-clip: text` + `-webkit-text-fill-color: transparent`. That fill
**inherits**, and it beats `color` on the descendant. Any component nested in
such a button — for this bar, the EE chip inside "Ask Ariane" — paints its
glyphs invisible: the chip rendered as a coloured pill with no "EE" in it, in
both themes.

The library documents the trap in its own source ("breaks if the child has
nested elements"), which makes it a known sharp edge rather than a surprise —
but a consumer only meets it after shipping the bug.

**Fixed product-side** in `createTextGradientSx`: element children get
`-webkit-text-fill-color: currentColor` back, bare text nodes keep the
gradient. Measured on the bar's chip (8px from the label, own fill and
background restored, at rest and on hover, dark and light) and on the
product's text-only gradient buttons, which have no element children and are
therefore unchanged.

**Shipped by library PR #116** — ✅ CLOSED at pin `7e7b417`. The built CSS now
carries `.text-gradient-*>*{-webkit-text-fill-color:currentColor}`.

**One difference worth naming, because it bit us.** The library hides the label
with the fill alone; OpenCTI's own `createTextGradientSx` also set
`color: transparent`. With both, the reset resolves `currentColor` back to
transparent and a nested child stays invisible anyway — the reset only works
because the colour underneath it is real. The product recipe was aligned on the
library's, and a test fails if `color: transparent` returns.

---

## 26. A library `Tooltip` throws without a `TooltipProvider`, and nothing says so at the type level

**Where it bit.** The bar had a `TooltipProvider` and no other screen did. Moving
the import control onto the library `Tooltip` made it throw — *"`Tooltip` must be
used within `TooltipProvider`"* — on the three screens outside the bar that
render the same control. TypeScript compiled it, ESLint passed it, and the bar
itself looked fine: only a rendered-DOM test caught it.

**Fixed product-side** by providing once at the private app's root, which is the
Radix-recommended placement, and dropping the bar's own.

**Asked.** Nothing about the API — this is Radix's contract and the error message
is good. Worth a line in the `Tooltip` documentation page saying where a product
is expected to mount the provider, so the first consumer does not discover it
through a crash on a screen they were not looking at.

---

## 27. `Badge`'s default tone changed under a consumer, and nothing announced it

**What happened.** At pin `35a4768` (library PR #119) the default `tone` moved
from `brand` to `error`. The bar's unread marker passes no `tone`, so it went
from the brand blue to red without a line of product code changing.

That is a legitimate library decision — an unread count arguably *is* an alert —
and the product is taking the new default rather than pinning the old look. But
a default that repaints a shipped consumer is a breaking visual change, and this
one arrived inside a feature commit titled for the Spinner's new tier.

**Measured, so the choice can be made on values rather than memory:**

| Theme | Default (`error`) | `tone="brand"` |
|---|---|---|
| Dark | `rgb(136,17,6)` counter, `rgb(241,67,55)` dot | `rgb(66,202,255)` |
| Light | `rgb(245,114,102)` counter, `rgb(184,24,10)` dot | `rgb(0,21,168)` |
| Custom | `rgb(136,17,6)` counter, `rgb(241,67,55)` dot | `rgb(66,202,255)` |

**Asked.** Flag a default-value change in the release note the way a removed
prop would be. A consumer cannot diff what it never wrote.

---

## 28. `Badge` describes the element it is given, so it must be given the control

**Not a library defect — a consumer trap the API cannot see.** `Badge` clones
`aria-describedby` onto its single child element. The bar handed it the glyph,
and `TopBarIconLink` renders the glyph inside `aria-hidden="true"`, exactly as
`IconButton` does. The reference therefore landed on a node outside the
accessibility tree.

**Measured through CDP** (`Accessibility.getPartialAXTree` on the anchor), the
three themes, before: role `link`, NAME `"Notifications"` from
`attribute[aria-label]`, **DESCRIPTION `""`** — the count was announced by
nobody, while a DOM sweep found the text and read as if it worked. That is the
whole point of measuring the computed tree instead of the markup.

**After**, the badge wraps the anchor: NAME `"Notifications"`, **DESCRIPTION
`"5 unread"`**, `aria-describedby` on the `<a>` itself, in dark, light and a
custom theme.

**Ask.** A dev-only warning when the element `Badge` is about to describe is
`aria-hidden`, or sits inside something that is — the same shape as the
existing warning for a non-element child. It is cheap and it catches the one
mistake the type system cannot.

---

## 29. A component that names its props swallows what `asChild` clones onto it

**Ours, found by the same pass, and worth writing down for the next pilot.**
`TopBarIconLink` destructured the five props it knew about. `TooltipTrigger
asChild` clones its handlers, its `data-state` and its ref onto that component,
and every one of them was dropped: measured, the Triggers and Notifications
tooltips **never opened**, on pointer or on keyboard, while the tooltip on the
library `IconButton` next to them did. Nothing was red; the markup looked
right.

Fixed by forwarding the ref and spreading the rest onto the anchor — and
`className` and `style` are merged rather than spread, because a cloning parent
passes `className: undefined` and that replaced the library variant outright:
the control measured **24×28 instead of 36×36**, with no size class left on it.
Both are guarded by tests now.

**Lesson for the playbook.** A hand-rolled stand-in for a library component
(entry 13's `IconButton asChild` gap is what forces one here) must forward ref
and rest props, or it is not a drop-in — and the failure is silent in both
directions.

---

Raised during: the **Paper pilot, phase 0** — bump from pin `35a4768` to
`a22b188b28bc151f930d19d4f8ed7114df581e6e` (head of `origin/main`, carrying
#121, #123/#124 and #125). Everything below is measured on the DOM rendered by
the installed build, in this product's real MUI theme, with the app's complete
stylesheet stack loaded. Entries 30-33 are Paper gaps; 34-35 are method
findings the next bump will hit again.

**Closed by this bump, re-measured rather than assumed:** the `padding` prop
exists on the 0/8/16/24/32 scale and all five classes ship in `dist/index.css`;
`title`/`action` are real props rendering a header row above the surface;
the host-theme contract works in both directions (re-declaring the per-layer
base repaints, re-declaring the alias does nothing); the border is its own
`--border-elevation-subtle-soft` token at 15 % dilution.

## 30. An off-scale `padding` still renders 0px — and OpenCTI's two commonest values are off-scale

Same defect OpenAEV raised as its #32, unchanged at this pin, but the blast
radius here is different enough to re-state.

**Measured on the installed build:** `<Paper padding={15}>` and
`<Paper padding={20}>` both render **no padding class at all** — computed
padding **0px**. Not the default 24, not the nearest step, no warning.

**Why it is worse in this product.** OpenAEV's call sites were at 0 and 16, so
the trap was reachable only by mistake. OpenCTI's 28 container surfaces measure:

| padding | sites |
|---|---|
| 0 | 15 |
| **15** | **4** |
| 16 | 3 |
| **20** | **2** |
| asymmetric | 3 |

**15 and 20 are the values an agent converting these files will reach for
first**, because they are what the source says. TypeScript rejects them in a
`.tsx`, but `StixDomainObjectAuthorKnowledge.jsx` is `.jsx` and this product's
tsconfig sets `allowJs` without `checkJs` — no prop checking at all there. A
dynamic value escapes the types even in `.tsx`.

**Ask.** Unchanged from OpenAEV #32: make the runtime say something, per
AGENTS.md "Prop contract violations — dev-only warning, never throw". The
`warnOnUnsupportedProps` helper already shipped in this pin covers *unknown*
props; it does not cover a *known* prop with an off-scale value. That is the
one line missing.

---

## 31. The `padding` scale cannot express 15px, 20px, or any asymmetric padding

**Needed.** An iso-density migration: each converted surface keeps exactly the
padding it renders today.

**Today.** The scale is 0/8/16/24/32 and the prop is **uniform**. Measured
against OpenCTI's real values, **9 of 28 sites (32 %) are inexpressible**:

| value | sites | nearest expressible | cost |
|---|---|---|---|
| `15px` | 4 | 16 | **+1px on all four sides** |
| `20px` | 2 | 16 or 24 | **±4px, equidistant** — no "nearest" exists |
| `8px 15px 0 15px` | 2 | — | asymmetric, **inexpressible** |
| `20px 20px 0 20px` | 1 | — | asymmetric, **inexpressible** |

**The escape hatch does not exist here.** OpenCTI does not compile Tailwind; it
consumes the pre-built sheet, so `className="p-[15px]"` resolves to nothing.
And re-adding a hardcoded padding class on a library Paper is exactly what this
migration's conformity guard is meant to redden.

**Ask.** Two separable questions, and the first is the cheap one:

1. **Is the scale the whole answer?** 15 and 20 are not design decisions in
   OpenCTI, they are pre-token legacy — a design arbitration that says "15
   becomes 16" would close 4 sites at a stroke. That is Sandy's call, not the
   library's, but the library should say whether it *wants* to grow steps or
   wants products to converge onto the scale.
2. **Asymmetric padding.** Three sites use a bottom-less padding
   (`… 0 …`) so that a child's own trailing margin does not double up. If the
   answer is "never", those three leave the Paper waves permanently and should
   be recorded as such, the way `DetailHero` was.

---

## 32. `Paper`'s border cannot be turned off, and it has no shadow — 7 sites need both

**Needed.** OpenCTI's container surfaces are **not** uniform. Measured:

| | sites | border | shadow |
|---|---|---|---|
| `variant="outlined"` | **21 / 28** | `1px solid rgba(255,255,255,.12)` | `none` |
| no `variant` | **7 / 28** | **`0px none`** | **MUI elevation shadow** (`rgba(0,0,0,.2) 0 2px 1px -1px, …`) |

The library `Paper` draws a border at every elevation, always, and measures
`box-shadow: none` at all four. So for those 7 sites a swap **adds** a border
that is not there and **removes** a shadow that is — two losses at once, and
neither is expressible.

For the other 21 this entry does not apply: the border is present on both
sides and only the tone differs (product 1,32:1 against its own surface; library
1,09:1 dark, 1,15:1 light). That is the tone #125 deliberately chose and it is
not raised as a defect.

**Ask.** Not necessarily a `border={false}` prop. The question to settle is
whether a surface that delimits itself by **shadow** rather than by **border**
is a Paper at all in this design system, or a different component — the same
shape of question `DetailHero` forced. Either answer unblocks these 7; no
answer leaves them on MUI while everything around them moves.

---

## 33. `title` / `action` exist now, and are still not adoptable here

**Not a blocker** — the wave's arbitration already says the product keeps its
own header when the library's is not ISO. Recorded with OpenCTI's numbers so the
decision is not re-litigated per product.

Two sites have a title above the surface (`ScaleConfiguration.tsx:209`,
`StixDomainObjectAuthorKnowledge.jsx:273`), both
`<Typography variant="h4" gutterBottom>`. Measured against the library's row:

| | product | library |
|---|---|---|
| height | **15,0 px** | **24,0 px** |
| weight | 500 | 400 |
| line-height | 14,82 px | 18 px |
| letter-spacing | `normal` | 0,09 px |
| colour | primary `rgb(242,242,243)` | secondary `rgb(175,176,182)` |
| gap to surface | 4,2 px | 8,0 px |

**+12,8 px of vertical per panel**, plus a weight and colour change. Not ISO.

**The second half matters more.** OpenCTI's dominant "titled panel" shape is not
a title above the surface at all — it is a **banner inside** it: eight sites
(`sso_definitions/*`) render `<Box sx={{ px: 2, py: 1.5, backgroundColor:
'action.hover' }}>` as the Paper's first child, clipped to the radius by
`overflow: hidden`. `title` renders **above** the surface, outside the border,
with no background. It cannot express this shape at any typography.

**Ask.** Nothing urgent. But if a titled-surface variant is ever specified,
the inset-banner shape is the one this product actually uses, 8 times to 2.

---

## 34. The token rename left three dead references in this product — and all three were silent

OpenAEV raised this as its #33 with three dead references, one of them loud (a
TypeScript error). **In OpenCTI all three are silent**: `tsc --noEmit` passes
with zero errors, eslint passes, the build passes.

| reference | file | shape | measured consequence |
|---|---|---|---|
| `var(--color-filigran-brand-primary-transparency)` **read** | `TopBarIconLink.tsx:8` | dangling `var()` in a string | the selected top-bar link's background has no value. `TopBar` and `NavBar` are **siblings** (`private/Index.tsx:122-123`), so no product ancestor declared it. |
| `--color-filigran-brand-primary-transparency` **declared** | `NavBar.tsx:101` | a product-set custom property nothing reads any more | the library's Navbar renders `bg-filigran-brand-primary-transparency-10`, which reads the **new** name. Measured: the selected row painted `srgb(0.259,0.792,1)` — **Filigran default blue** — instead of the customer accent `#ff8a3d`. |
| the same literal, **asserted** | `TopBarIconLink.test.tsx:29` | the test compares the string, not the resolved colour | it stayed **green** on a dead reference. |

The second one is the new shape worth naming: a rename breaks not only what a
product **reads** but also what it **writes**. A host that re-declares a token
to theme a library component is, by construction, coupled to the token's name —
and there is no signal at all when the library stops reading it.

**Ask.** Unchanged and still small: a machine-readable rename map in the
release (old name → new name) so a consumer can grep for the old names rather
than having to notice their absence. The write direction makes it more valuable,
not less — a consumer can only audit its own declarations against a list of what
the library actually reads.

**Method note for the next bump, OpenCTI included.** Regenerating the bridge is
necessary and not sufficient. Grep the whole product source — not the
`wiredFiles` — for `var(--token)` in string literals **and** for library utility
classes written as literals, then cross-check every hit against the tokens and
classes actually present in the **installed** `dist/index.css`. Add a third
sweep the OpenAEV entry did not have: **every custom property the product sets**
(inline `style`, CSS files) whose name belongs to the library's namespace.

---

## 35. A product `:focus { outline: 0 }` is here too

Exactly OpenAEV's #34, same rule, same file role: `src/static/css/index.css:26`
carries `:focus { outline: 0 }`, applying to every focusable element in the
application, and it wins over the library sheet.

Nothing is broken today — #123 replaced the navbar's focus ring with an **inset
border**, and a border is not an outline. But the library's own accessibility
contract mandates a `focus-visible:ring-2` pattern for every interactive
component, and a ring is `outline`-based in Tailwind. **Every other library
component this product adopts is one `:focus { outline: 0 }` away from having no
visible focus indicator**, and no gate in either repo would report it.

**Ask (both cheap, first one cheapest).** Document the host prerequisite in the
consumer section next to the theme class, the fonts and the no-preflight rule:
a host must not neutralise `outline` globally, and here is the rule shape the
library relies on. Then decide whether the inset-border indicator is a
deliberate robustness property worth generalising.

**Product-side note.** The rule is old, broad, and not this migration's to
remove — deleting it changes focus rendering across the whole application. It is
flagged, not touched.

---

## 36. The shipped stylesheet carries only the utilities the library itself happens to use

Raised while converting the warm-up lot (the 8 SSO header panels), and it is
the same root cause that priced the asymmetric-padding question.

**Needed.** Two things the eight panels do today and must keep doing: a top
margin (`mt: 2` → 16px, `mt: 2.5` → 20px on one of them) and
`overflow: hidden`, which is load-bearing — it clips the inner title banner to
the surface's 4px radius. Neither is a padding, so neither belongs in the
`padding` prop.

**Today.** Measured against the installed `dist/index.css` at pin `a22b188`:

| class | in the shipped sheet |
|---|---|
| `overflow-hidden` | ✅ present |
| `mt-4` (16px) | ❌ **absent** |
| `mt-5` (20px) | ❌ **absent** |

So `overflow` could stay a class and the margin could not. This product does
not compile Tailwind — it consumes the pre-built sheet — so an absent class
resolves to nothing at all, silently. The margin is posed in `style` instead,
marked `FDS-WORKAROUND #36` in all four files.

**The same absence prices a design decision.** The per-side padding classes an
asymmetric `padding` API would need are present only where some library
component happens to use them:

| | 0 | 8 | 16 | 24 | 32 |
|---|---|---|---|---|---|
| `pt-` | ❌ | ❌ | ✅ | ❌ | ❌ |
| `pr-` | ❌ | ✅ | ✅ | ❌ | ✅ |
| `pb-` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `pl-` | ❌ | ❌ | ✅ | ✅ | ✅ |

**8 of the 20 exist, by accident.** This is exactly the `p-8` situation before
#125 — a class the API would emit, absent from the sheet, resolving to 0px with
no error — multiplied by four sides. Any per-side padding API has to safelist
all 20 explicitly, the way `src/tokens/index.css` already safelists the five
`p-*`, and `paper-padding-emission.test.ts` has to assert all 20 compile.

**Ask.** Not "ship all of Tailwind". Two narrower things:

1. **Safelist the utilities the library's own public API can emit**, and pin
   them with the emission test. That is a closed, enumerable set — it is what
   #125 did for `p-8` — and it makes the sheet's contents a consequence of the
   API rather than of which component happened to use what.
2. **Say, in the consumer docs, that the sheet is not general-purpose.** A
   consuming agent's reasonable assumption is that a Tailwind-looking class
   works; the failure when it does not is silent and visual-only. One sentence
   plus the safelist list would close the whole class of bug — the same shape
   of ask as the `title`-is-not-a-slot documentation line in #33.

---

## 37. `Paper`'s title row cannot follow the host's text colour, and that blocks adoption

**Raised during the Paper pilot, from a measurement that changed the decision.**
The arbitration was to adopt `title`/`action`; this entry is why OpenCTI is
not adopting them yet.

**Needed.** OpenCTI's theme is customer-configurable per tenant, and
`theme_text_color` is one of the editable fields. Both of the product's panel
heading levels take it:

```ts
// ThemeDark.ts / ThemeLight.ts — typography
h3: { fontSize: 13, fontWeight: 400, fontFamily: 'Geologica', color: text_color, … }
h4: { fontSize: 12, fontWeight: 500, color: text_color, … }
```

`text_color` is the 9th argument of the theme factory — the tenant's
`theme_text_color`. A titled panel therefore follows the customer's text colour
today, on every screen.

**Today.** The library's title row paints `text-default-secondary`, a fixed
token. Measured at the DOM on three representative titles:

| | product `h4` | product `h3` | library `title` row |
|---|---|---|---|
| colour | `text_color` — **the customer's** | idem | **`--text-default-secondary`**, fixed |
| size / weight | 12px / 500 | 13px / 400 | 12px / 400 |
| family | IBM Plex Sans | **Geologica** | IBM Plex Sans |
| height | 15px | 15px | **24px** |
| rendered `text-transform` | `none` | `none` | `none` — identical |

**Consequence.** On a tenant with a customised `theme_text_color`, adopting
`title` makes every converted heading **stop following that colour**. That is
not a change of style — it is a **regression of a configured behaviour**, and it
is exactly the class of defect entry #28 raised for the surface colour and the
15%-border round then fixed for the border. The header is the third property of
the same component, and the only one still unreachable.

Worth noting what is NOT the problem: the typography differences above are real
but arbitrable, and the `text-transform` scare is not one — OpenCTI's theme
declares `lowercase` on `h3`/`h4` but `MuiTypography.styleOverrides.root` sets
`textTransform: 'none'` and wins, so the rendered text is identical on both
sides. Only the colour blocks.

**Ask.** Let the title row's colour be reachable by the host, the same way the
surface and the border already are — a per-layer base the host may re-declare,
or a documented custom property. The mechanism from #28 is already proven in
this product: re-declaring `--bg-elevation-default-layer-1` repaints the
surface, `--border-elevation-subtle-soft-layer-1` repaints the border. A
`--text-*` equivalent for the header row would close it.

**Removal test.** On a tenant whose `theme_text_color` differs from the default,
a `<Paper title="…">` header renders in that colour rather than in
`--text-default-secondary`. Until then OpenCTI keeps its own header above the
surface and does not pass `title`/`action`.

**Scope of what this unblocks, measured.** `Card.tsx` has **219 call sites**, and
**174 of them pass `title=`** — 79 %. So the `title`/`action` question and the
Card component question are **one decision, not two**: the day the header colour
is reachable, 174 sites become expressible in one move.

## 38. `Navbar` declares neither an anchoring inset nor a stacking level, so every host invents both

**Raised from a regression this pilot shipped and did not see.** Two defects were
reported on the running application after the wave closed. Both trace to the same
missing contract, and neither was visible to `tsc`, to eslint, to the build, to
the conformity gate or to the unit tests.

**What the component does today.** The `<nav>` it renders carries a background
and a width, and nothing else about where it sits in the page. It declares:

| | value shipped |
|---|---|
| `position` | none — the host must choose |
| horizontal inset | none |
| `z-index` | none (`auto`) |

**Why that is not neutral.** The rail is not an ordinary block: it is the
application's persistent shell. Two properties are load-bearing for it and for
no other component, so leaving them unset does not defer a style choice — it
defers a correctness requirement.

*Anchoring.* OpenCTI gave it `position: sticky` with a `top` inset (its own
rail-height workaround, #11). Sticky anchors only on the axes it is given an
inset for, so the rail held vertically and rode the horizontal scroll. Measured
drift, against a master build of the component it replaced:

| viewport | content overflow | legacy MUI Drawer paper | this component, `sticky` + `top` |
|---|---|---|---|
| 1024 | 376px | `fixed` — drift **0** | drift **−376px** — rail off screen |
| 1280 | 120px | `fixed` — drift **0** | drift **−120px** |
| 1440 | 0 | drift 0 | drift 0 |

*Stacking.* The legacy rail's effective level was **999**: its Drawer paper
carried `z-index: 1200`, but that paper sat inside the stacking context its own
root created — the root was a FLEX ITEM of the shell carrying `z-index: 999`, and
z-index applies to flex items even when static. The `<nav>`
paints at `auto`, so a `z-index: 1` sibling wins. Four OpenCTI toolbars paint a
full-viewport background and offset only their content (`padding-left`); all four
declare `z-index: 1`. Measured with `elementFromPoint` at the centre of the rail:

| | legacy Drawer | this component |
|---|---|---|
| knowledge graph | rail wins the pixel | **bar wins** |
| container timeline | rail wins the pixel | **bar wins** |

**The signal is that the two hosts answered differently.** OpenAEV anchors its
rail with `position: fixed; left: 0` — measured drift 0, so it does not have the
anchoring defect. But its rail also paints at `z-index: auto`, so it carries the
same stacking gap; it is simply not reachable there, because OpenAEV has no
toolbar that aligns itself on the rail width (zero occurrences of a rail-width
offset in `openaev-front`). One missing contract, two different host answers, one
latent defect and one shipped regression.

**Asked.** Ship a documented default the host can override, rather than nothing:

1. a **stacking level** on the rail — ideally through a token in the same family
   as `--fds-z-overlay`, e.g. `--fds-z-navbar`, defaulting above ordinary
   application chrome and below overlays, so a host that needs a different order
   redeclares one custom property instead of reverse-engineering a value;
2. an **anchoring contract** — either the component anchors itself, or the
   documentation states which axes the host must pin and warns that a
   single-axis `sticky` leaves the other axis scrolling.

**Why it stayed invisible.** The level that mattered (an effective 999) lived on
the MUI Drawer that the migration deleted. Nothing carried it forward, and
nothing failed: the types are satisfied, the rendered rail is correct at any
viewport wide enough not to overflow, and the defect only appears below a
1400px-wide shell — a width no test exercises.

**Removal test.** Delete the `.app-navbar { left: 0; z-index: 1200 }` block from
`design-system-host.css`, load the knowledge graph of any container at a 1280px
viewport, scroll right: the rail must stay at the left edge and must keep the
pixel at its own centre. If it does, the workaround is retired.

## 39. `Chip` normalises its label's type but not its own root, which makes the component impossible to inspect correctly

**Not a rendering defect.** Raised because it cost a round of confusion on a
change that was correct: 14px was read on the EE chip where the pin bump had
just taken it to 12px, and both readings were true of different nodes.

**What is measured.** The component sets its typography class on the LABEL span
only. The root — the visible, clickable box — declares no font size, so it
inherits the host's. Measured in the running application, on the EE chip inside
OpenCTI's Ask Ariane button, at pin `f86e76e`:

| node | `font-size` | `font-weight` | box |
|---|---|---|---|
| label span (`content-compact-medium`) | **12px** | 500 | 14.19 × 18 |
| **chip root** (`inline-flex h-6 items-center`) | **14px** | 600 | **30.19 × 24** |
| host `<span class="text-gradient-ia">` | 14px | 600 | 106.44 × 24 |
| host `<button>` (Ask Ariane) | 14px | 600 | 166.44 × 36 |
| `<header>` | 14.4px | 400 | 1464 × 68 |

The root's 14px/600 is the host button's, inherited through two levels. Nothing
renders wrongly: the height is pinned by `h-6` and the truncation by a fixed
`max-w-[250px]`, so no dimension is derived from the inherited size.

**Why it still matters.** An element picker selects the box, not the text node
inside it, so the DevTools Computed panel reports the HOST's size for the chip —
14px here — while the label renders 12px one level down. The component therefore
cannot be verified by inspecting it, only by knowing in advance which descendant
to select. **And it will recur in every host context with a different
typography**: the number the root reports is a property of the surrounding page,
not of the chip.

**Asked.** Let the root normalise its own type rather than leaving the label to
do it alone — the root declaring the same size the label resolves to would make
the two agree, and would make the rendered chip independent of whatever type
scale the host happens to apply around it.

**Removal test.** Render the chip inside a container at 20px, inspect the chip
root: its computed `font-size` must be the chip's own value, not 20px.

## 40. A product global `a:hover` / `a:focus` reset removes the breadcrumb link's only affordance

Third in the family of #16 and #35: a broad, old product rule in
`src/static/css/index.css` reaching a library component. This one is the first
where the property it neutralises is the component's accessibility mechanism.

**Needed.** Since the library's 2026-08-20 redesign a linked and an unlinked
breadcrumb entry paint the SAME colour token (`--text-default-secondary`), so
the permanent underline is the only visual means saying which entry is
clickable. The component's own RFC (§9 Q12) makes it load-bearing and locks it
with two named guards, and states that hover and focus keep it while the label
brightens to primary.

**Today.** `index.css:33-37` carries
`a, a:hover, a:visited, a:focus { text-decoration: none }`, loaded after the
library stylesheet. Measured in a real browser, both modes, on the converted
wrapper:

| state | `text-decoration-line` / `-thickness` |
|---|---|
| rest | `underline` / `from-font` — the library wins, `.underline` (0,1,0) over `a` (0,0,1) |
| hover | `none` / `auto` — `a:hover` is (0,1,1), one pseudo-class above the utility |
| real keyboard focus | `none` / `auto` — same, via `a:focus` |

Not a layer problem, and worth stating because #16 says otherwise for its own
case: `dist/index.css` declares only `@layer properties`, its utilities are
UNLAYERED, so plain specificity decides here. The focus ring is unaffected —
Tailwind v4 draws it with `box-shadow`, measured present on a real Tab despite
the `:focus { outline: 0 }` of #35, which answers the worry that entry raised.

**Consequence.** Nothing is non-conforming: 1.4.1 asks for the cue to exist, and
it does at rest, which is where the component places it. But the cue vanishes
exactly when the pointer or the keyboard reaches the link, which is not the
contract, and no gate in either repository can see it — the library's guards run
against the library's own stylesheet, and the product has no rendered-CSS check.
The product restores it with a rule scoped to `#page-breadcrumb`, the id its own
wrapper always sets.

**Ask.** Name this in the consumer prerequisites next to the theme class, the
fonts, the no-preflight rule and #35's `outline`: a host must not neutralise
`text-decoration` on `a:hover` / `a:focus`, because a component may carry a
non-colour affordance there. The general form of the ask is the one #35 already
made and this entry makes concrete — the library relies on host CSS it never
states, and each such reliance costs a product a workaround it cannot discover
except by measuring.

**Removal test.** Delete the `FDS-WORKAROUND #40` block from
`design-system-host.css`; hover a breadcrumb ancestor link and read
`text-decoration-line`. It must stay `underline`. Measured today with the block
removed: `none`, both modes.

**Product-side note.** The global rule is old and broad, and removing it would
change anchor rendering across the whole application. Flagged, not touched —
same treatment as #35.

---

## 41. The bridge-freshness guard compares two stale copies instead of the installed package

Not a token problem and not this product's: a structural blind spot in the
GENERATED conformity script, so it holds for every product that copies it.

**What it claims.** `check-fds-conformity.mjs` names its second check
`bridge-freshness`: "Best-effort freshness vs the design system's current
theme.css, IF filigran-design-system is checked out as a sibling repo."

**What it does.** It hashes `PRODUCT_ROOT/../filigran-design-system/packages/
filigran-design-system/src/tokens/theme.css` — a SIBLING WORKING TREE, on
whatever commit that checkout happens to sit — and compares it to the hash
recorded in the bridge sidecar. It never looks at
`node_modules/@filigran/design-system`, which is the only copy the product
actually consumes, and whose version is pinned in `package.json`.

**Measured here, on the pin bump that landed the disabled ramp:**

| | sha256 |
|---|---|
| hash recorded in the bridge sidecar | `87f2d00a…` |
| sibling working tree (15 commits behind `main`) | `87f2d00a…` ← what the gate compares |
| **theme.css actually installed at the pin** | **`3c0ef256…`** |

Two stale copies agreed with each other, so the gate reported
`bridge-freshness: OK` while the bridge was a whole token release out of date.
Exit 0, 57 checks, nothing to read as a warning.

**Why it matters more than it looks.** The failure is silent AND
self-reinforcing: the staler the sibling checkout, the greener the gate. A
product whose developer never pulls the library repo gets a permanently green
freshness check. And the sibling checkout is not declared anywhere — it is
resolved by relative path, so nothing states which commit the verdict was
computed against.

**Ask.** Hash the INSTALLED package
(`node_modules/@filigran/design-system/packages/filigran-design-system/dist/tokens/theme.css`),
which exists in every consumer by construction and matches the pin by
definition. Keep the sibling path as a fallback if useful, but report WHICH
source produced the verdict, and skip loudly rather than pass when the
installed copy is missing.

**Removal test.** Bump the pin across a token release without regenerating the
bridge. `bridge-freshness` must go STALE. Measured today: it says OK.

**Product-side note.** Nothing to work around here — the bridge was regenerated
in this change set from a library worktree checked out AT THE PIN, and the
sidecar now records `3c0ef256…`. The gate would have said OK either way, which
is the whole point of this entry.

---

## 43. View-constraining field: the product needs a PERCEPTIBLE state marker

**OPEN DESIGN QUESTION — @sandy 2026-08-26, V2.** Reformulated after she visited
the live site: **do NOT ship a library "shell tint" capability modelled on what
exists today.**

**Why the original ask was withdrawn.** The ask used to be "let a host tint the
field's border and label". Sandy went to the running instance and looked for the
current signal — a 1px grey border, measured going from `0px` to
`rgb(66,71,81)` 1px when the filter activates — and **did not notice it while
actively looking for it.** A state marker the user cannot perceive is not doing
its job, so copying it into the library would standardise something that does
not work.

**What is actually needed.** A perceptible marker for "this field is currently
constraining the view". The FORM is undecided and is Sandy's to design at V2 —
tint, icon, helper line, badge, something else. The library should not receive a
capability request until that pattern exists.

**Until then.** Both sites keep MUI with their markers. This is not a blocked
conversion waiting on a library prop; it is a conversion waiting on a design
decision, and the distinction matters for planning.

**Two sites, not one** (updated 2026-08-26 while converting the raw MUI
Selects). The second is `components/dashboard/DashboardRelativeDateSelect.tsx`,
whose caller `DashboardTimeFilters.tsx` passes `selectSx` to draw a border on
the field while a relative date is active — the same state-on-the-shell signal,
on a Select rather than an Autocomplete. So the gap is not specific to one
component or one screen: it is how this product marks a field as "currently
constraining the view".

**The first site.** `private/components/settings/sub_types/custom_views/CustomViewPreviewEntitySelector.tsx:105`
paints its `MuiOutlinedInput` fieldset AND its label
`designSystem.tertiary.orange.400` for as long as a preview entity is selected.
That is not decoration: it is how the screen says "you are previewing with a
substituted entity".

**Why no workaround was invented.** The library field owns its own border, so
the tint cannot be reached from the outside; and a hardcoded colour is forbidden
by the token rules. The conversion was written and then reverted rather than
drop a product state signal or ship a local variant of a library component.

**Status.** The site keeps MUI's Autocomplete, carrying FDS-WORKAROUND #43.
It is the only CTI Autocomplete site held for this reason.

**Removal test.** Not a contrast measurement — a perception one. Show the new
marker to someone who does not know it is there and ask them what the screen is
telling them. The old signal passed every automated check and still failed this,
which is the whole point of the reformulation.

## 44. Three Radix Selects in one dialog make an access-rights test intermittent

**Not a library ask yet — a reproduction request.** Recorded because the symptom
outlived the diagnosis.

**What happened.** `AuthorizedMembersField` and its per-row list item were
converted to the library Select. `tests_e2e/dashboardRestriction` then went
intermittent: the same commit failed one run and passed the re-run, always on
`getByRole('listbox', { name: 'Access right' }).getByText('can view')`, with
Playwright's "visible, enabled and stable" never satisfied inside 300s.

**What the pointer says.** Driven on the real dialog of a seeded dashboard: the
listbox opens with the right accessible name, its options measure 97x32 with
`pointer-events: auto`, `visibility: visible`, `opacity: 1`, well inside the
viewport, and `document.elementFromPoint` at an option's centre returns that
option's own span. Hittable by every measure available locally. Not reproduced.

**What is peculiar about this dialog**, and where the next look belongs: it
stacks THREE Radix Selects — the field plus one per member row — next to a MUI
Autocomplete, and the test drives the Autocomplete first. Radix Select is modal:
it sets `pointer-events: none` on `<body>` while open. Several of those
interacting is the untested combination.

**Status.** Both files reverted to MUI with FDS-WORKAROUND #44. An access-rights
control is not carried forward on the strength of a green re-run.

**Removal test.** Convert both, then run `dashboardRestriction` ten times in a
row. Ten greens, not one.

## 45. Select has no clear affordance, while Combobox has `ComboboxClear`

**Capability gap, one site so far.** `ThemeForm`'s "Right panel customisation"
picks a login-aside background type among three, and the empty string is a
legitimate product state: choosing nothing means the login page keeps its
default panel. MUI expressed that with an `endAdornment` holding a clear
`IconButton`, shown only while a value is set.

**Why the field cannot move as it stands.** The library Select exposes no
adornment slot and no clear part. `Combobox` has `ComboboxClear` for exactly
this need, so the asymmetry is the finding: the same product requirement is
served on one component and not the other. Converting anyway would mean either
losing the ability to empty the field, or inventing a "None" option — a product
UX decision that does not belong to a migration.

Distinct from #155's `startIcon`/`adornment`, which land on `ComboboxField`.
This one is about `Select`.

**Status.** `ThemeForm` stays on MUI with FDS-WORKAROUND #45.

**UNBLOCKED library-side 2026-08-30 — still OPEN here.** The asymmetry this entry
reports is gone: lib PR #190 (`1f7c64c`, merged 2026-08-29) gave `Select` its own
clear control, and that commit is an ancestor of the pin this product currently
resolves (`23e0826`), so the capability is installed, not merely merged. What is
NOT done is this entry's own removal test: `ThemeForm.tsx` still carries the
`FDS-WORKAROUND #45` marker and the field is still MUI, verified at
`origin/design-system/current` on 2026-08-30. The entry therefore stays open and
its compensation stays in the code. What it is waiting on changed, though — it
is now ordinary conversion work with a library that supports it, not a library
gap.

**Removal test.** Convert the field, set a background type, clear it from the
trigger without opening the panel, and confirm the submitted value is the empty
string — the same three steps the MUI version passes today.

## 46. `clearable` defaults to true, and the product's "no clear" was CSS

**Not a bug — a default that inverts a product intention silently.** Nine
already-converted fields lost their intended behaviour without a single line of
the diff showing it.

**How the product said "no clear button" under MUI.** Not with a prop. With a
stylesheet:

```js
autoCompleteIndicator: { display: 'none' },
// ...
classes={{ clearIndicator: classes.autoCompleteIndicator }}
```

Dropping `classes` is the correct move — it is a MUI-only escape hatch. But
`clearable` defaults to `true` in the library, so dropping it *grants* the
affordance the product had spent CSS to remove. Nothing in the diff reads as
"add a clear button", which is exactly why it survived review of eight commits.

**Found by audit, not by chance.** Every converted mount was compared against its
pre-migration source for `autoCompleteIndicator` or `disableClearable`, then
against its current source for any `clearable` prop. Nine files matched the first
and not the second: CaseTemplateField, CsvMapperField, JsonMapperField,
NotifierConnectorField, NotifierField, ObjectLabelField, StatusTemplateField,
StixCoreObjectOrCoreRelationshipLabelsView, ObjectAssigneeField. All nine now
pass `clearable={false}` with a comment saying why, and their dead style rules
are gone.

**The ask.** Nothing needs to change in the library — `clearable: true` is a
defensible default for a new component. This is recorded so the next consumer
knows that **a MUI prop absent from the target API is not always a prop to
delete**: sometimes it is a default to re-declare. The general form: for every
MUI-only prop dropped during a conversion, ask what the library's default is for
that behaviour, not just whether the prop still exists.

**Removal test.** None. This entry is a method note, not a defect.

## 47. The field-ornament batch is FOUR sites, not three

Correction to the count carried into this round. The ornament gap that #155
closes with `startIcon` / `adornment` on `ComboboxField` was scoped to three
sites: `LocationField`, `StixCoreObjectsField` and `EntitySelectWithTypes`.

Converting the raw `<Autocomplete>` population turned up a fourth:
`StixCoreObjectContainer` mounts a create `IconButton` inside its input's
`endAdornment`, merged with MUI's own adornment. Same shape, same need, same
blocker.

Worth distinguishing from `onCreateOption`, which the library already has and
which this migration used on five other fields: `onCreateOption` offers a create
row in the panel WHEN the typed text matches nothing. This site shows a
persistent create button regardless of input. They are not substitutes, and
swapping one for the other would be a product UX decision rather than a
migration.

**Status.** MUI with an FDS-ORNAMENT marker, to move with the other three on
#155's signatures.

Addendum to #47 — the batch is **five**. `FilterChipPopover`'s value field
carries the search-scope selector in its input `endAdornment` for STIX object
types. Same gap, same round. Full list: `LocationField`,
`StixCoreObjectsField`, `EntitySelectWithTypes`, `StixCoreObjectContainer`,
`FilterChipPopover`.

## 48. Naming a select next to a same-named input breaks `getByLabel`

**A regression I caused, and the reason is worth keeping.**

`ConfidenceInputSliderField` (confidence, score) renders ONE value twice: a number input
labelled with the field's label, and a select of the scale's marks. Under MUI the
select had no accessible name at all — its `labelId` pointed at an element that
does not exist — so I gave the converted trigger `aria-label={label}`, reasoning
that a screen reader hearing the name twice beats an unnamed combobox.

CI disagreed, precisely:

```
strict mode violation: ...getByLabel('Confidence level') resolved to 2 elements:
  1) <input  ... name="confidence" ...>   aka getByRole('spinbutton', ...)
  2) <button ... role="combobox" aria-label="Confidence level" ...>
```

`tests_e2e/incidentResponse` failed on the run and on the retry. Reverted: both
triggers are unnamed again, which is what MUI shipped.

**The gap is real and stays open.** Two controls for one value is the product's
design; the library cannot fix that, and inventing a second user-visible string
to disambiguate is a product wording decision. The options are a distinct label
for the select ("Confidence scale"?), an `aria-labelledby` pointing at the shared
field label with the input marked as the primary control, or accepting one
unnamed combobox. That is Sandy's call, not a migration's.

**The lesson, generalised:** adding an accessible name is not a free improvement.
It is a change to the accessibility tree, and the accessibility tree is what the
E2E suite queries. `aria-label` on a converted trigger must be checked against
every other control in the same container, not just against the field it names.

**Met again, 2026-12-02:** the frequency filter of the investigation matrix
(`MatrixFrequencyPanel.tsx`) draws one minimum twice, a `Slider` and a number
`Input`. With no visible label in the panel, both need a name, so they get two:
`Minimum frequency` (slider) and `Minimum frequency value` (field). Playwright's
`getByLabel` matches a substring by default: a spec must pass `exact: true` to
reach the slider alone.

## 49. Select orphans its panel on Tab — and it is NOT the CI blocker

**Two E2E specs, one signature, not yet diagnosed. CI is 25/27 on
`7e785aa8ec`; these are the two.**

```
group1  backgroundTask.spec.ts       ✘ run and ✘ retry
        locator resolved to <button class="…DataTableToolBar-button-104…">Update</button>
        Error: locator.click: Test timeout of 200000ms exceeded.

group0  rfis.spec.ts                 ✘ run and ✘ retry
        locator resolved to <button class="…MuiButton-textPrimary…">Add</button>
        Error: locator.click: Test timeout of 200000ms exceeded.
```

**Why the signature matters.** The element is FOUND — Playwright prints the
resolved node. It then waits for the element to be actionable and never gets
there. That is not a stale locator (which fails with "element(s) not found", the
shape of the two failures already fixed on this branch). It is something sitting
between the cursor and a button that exists.

**The hypothesis, and it is only that.** Radix Combobox is modal: it sets
`pointer-events: none` on `<body>` while its panel is open. Measured directly
during the pointer proofs in this wave — `bodyPE` goes to `none` on open and back
to `auto` after a selection. If a panel closes by a path that does NOT restore it
— blur, Escape, unmount while open, or a second overlay closing out of order —
every later click in the application resolves and then times out, which is
exactly what both specs show. Both failing screens mount converted comboboxes:
`DataTableToolBar` (18 in this wave) and the RFI creation form (author and
external references).

**Same family as #44**, where three Radix Selects in a MUI Dialog made
`dashboardRestriction` intermittent and the mechanism was never pinned down.
This is the second sighting and the first with a reproducible CI signature.

**The next diagnostic, in order.** On a converted screen: open a panel, close it
by each path in turn — select, Escape, click-outside, blur via Tab, and unmount
the field while open — and after each read
`getComputedStyle(document.body).pointerEvents`. Any path that leaves `none` is
the bug. Then check whether two overlapping modals (MUI Drawer + Radix panel)
restore in LIFO order.

**Status.** Not converted-and-broken, not reverted: the two specs fail and the
cause is open. Nothing on this branch should be read as "E2E green" until this
line is closed.


### #49 — RESOLVED as a diagnosis, and my hypothesis was wrong twice

**Measured, not argued.** Measured on a standalone bench — React plus the built
design system, no OpenCTI code — driven by Playwright, five close paths, both
themes. The bench itself is not kept here; see the note under STATUS below.

| Component | select | Escape | click outside | Tab | unmount while open |
|---|---|---|---|---|---|
| library `Select`   | restored | restored | restored | **LEAKS `none`** | restored |
| library `Combobox` | untouched | untouched | untouched | untouched | untouched |

**Correction 1 — wrong component.** This entry blamed Combobox. Combobox mounts
`PopoverPrimitive.Root` with `modal: false` and therefore never reaches the code
that writes the property; it is provably immune on all five paths. Only `Select`
is modal. Reading the bundle would have said so before any measurement.

**Correction 2 — not a failed cleanup.** The named path is a real `Tab` on an
**open** Select: focus leaves without the panel closing —
`stillOpen=true, triggerExpanded=true, activeElement=DIV, popperLayers=1` — so
`react-dismissable-layer` is *correct* to keep `pointer-events: none`. The defect
is the orphaned open panel, not the restore.

**Attribution: upstream.** The identical test against raw
`@radix-ui/react-select` behaves the same (`stillOpen=true bodyPE=none
laterClickBlocked=true`). `SelectContent` forwards only `position`, `sideOffset`
and `className` and disables no dismissal. The behaviour is Radix's; the design
system's part is shipping Select on a modal primitive without mitigation while
its own Combobox opted out. Library decision, no product workaround.

**Correction 3 — it does not explain the CI failures.** `backgroundTask` and
`rfis` contain no `Tab` press, verified by grep across both specs and their page
models. The leak is real and independent.

### The CI blocker: where the evidence actually points

`taskPopup.pageModel.launchAddLabel` ends with
`getByRole('button', { name: 'Update' }).click()`, and CI reports the locator
resolving to `<button class="…DataTableToolBar-button-104…">Update</button>` —
the **toolbar's** Update, which sits behind the open mass-edit dialog and is
therefore covered, hence a resolve-then-timeout. Previously the same locator must
have resolved to the *dialog's* Update.

That page model also drives the two selects **positionally** —
`getByRole('combobox').first()` and `.nth(1)` — which is exactly the kind of
locator that shifts when the number or order of comboboxes on a screen changes.
`DataTableToolBar` still holds 2 unconverted MUI Selects next to 18 converted
Comboboxes.

**Next step, ordered:** count `[role="combobox"]` in that dialog before and after
the conversion, and check whether `getByRole('button', {name:'Update'})` matches
more than one node once the dialog is open. Do not start from the pointer-events
theory — it is measured and it is not this.

### #49 — STATUS: accepted as a known library defect, deferred to V2

Sandy's decision: the Select fix (non-modal, or dismiss on focus-out) does **not**
land before the 31st. Owner is the **library**, to be treated in V2.

Carried here as the durable record. The bench that produced it has been deleted
from this branch: it is test scaffolding for a library defect and has no business
shipping inside the product. Its verdict was 10 pass / 2 fail, both failures
`select — close by Tab blur`, one per theme, the two Combobox rows untouched.

**The library has no test covering this.** Checked at pin `fc24f4b`: the only
`pointer-events` assertion in `Select.test.tsx` is a disabled item's class, not
`body.style.pointerEvents` after Tab. So V2 starts by re-creating the failing
test — a React host plus the built library, Tab out of an open `Select`, assert
`document.body.style.pointerEvents` is not `none` — rather than by reading a
bench that no longer exists.

**No product workaround and no improvised mitigation.** Nothing in OpenCTI is to
be changed to dodge this — not a `modal` override at a call site, not a Tab
handler, not a focus trap. A product that papers over it makes the library defect
invisible and unfixable.

## 50. `closeOnSelect` defaults to false in multiple mode, where MUI closed

**The cause of the two failing E2E specs. Found, fixed, and measured — and it is
NOT #49.** Companion to #46: same shape, a default that silently inverts a
product behaviour.

**What the specs saw.** `getByRole('button', { name: 'Update' })` resolved to a
real, visible button and the click timed out. Reproduced on the bench, verbatim
from `taskPopup.launchAddLabel`:

```
after picking a value:
  openListboxes = 1                       <- the panel did not close
  elementFromPoint(Update centre) = SPAN.flex min-w-0 flex-1 items-center pr-2
                                          <- a library OPTION ROW covers it
  click Update -> Timeout 6000ms exceeded
```

The panel is not modal and does not block anything globally — it simply **overlays
the dialog's own action button**, because the mass-edit dialog is narrow and the
option list is long.

**Why.** The library documents `closeOnSelect` as **false** in multiple mode: a
deliberate design choice, and the better one for picking several values in open
space. But **none** of the ~30 MUI mounts this migration converted passed
`disableCloseOnSelect` — verified against the pre-migration tree — so every one of
them closed after each pick. The conversion flipped the behaviour everywhere and
it only *fails a test* where the panel happens to cover something.

**Fix, parity not workaround.** `ComboboxField` now defaults
`closeOnSelect` to `!!multiple`, documented at the prop, with
`closeOnSelect={false}` available to opt a site into the library behaviour. The
direct `<Combobox>` compositions declare it individually. `EntitySelect` keeps
`closeOnSelect={!multiple}` because its MUI original DID pass
`disableCloseOnSelect={multiple}` — the one site where staying open is parity.

**Measured before / after** on the mass-edit dialog:

| | panel after pick | at Update centre | click |
|---|---|---|---|
| before | open | a library option row | Timeout |
| after | closed | the Update button itself | **succeeded** |

**Honest limit.** `backgroundTask` is proven fixed by measurement above.
`rfis` has the identical mechanism by code reading — `ObjectParticipantField` is
multiple, its MUI original closed on select, and `participantsForm.getAddButton()`
is the dialog's own Add directly beneath the field — and it is covered by the same
adapter default, but I could NOT reach that dialog on the bench with a generic
locator, so it is fixed-by-the-same-cause and not independently exercised.

**FOR SANDY:** this restores MUI behaviour, not the library's intent. If you
prefer the library's multi-select UX (panel stays open), it is one prop —
`closeOnSelect={false}` — and the specs that click a button under the panel would
need the dismissal instead.

## 51. TLP chips cannot be expressed: `ComboboxChips` has no per-option tone

**Sandy's chip decision, and the part of it the current API cannot carry.**

The decision: library chip geometry everywhere (24px, lowercase, text width);
**exception — TLP chips stay UPPERCASE and their colour goes through the system
tones, never a free hex.**

Two converted fields put TLP markings through `getChipColor`:
`ObjectMarkingField` and `GroupEditionMarkings`, both as
`(option) => option.color`, where `color` is the marking's `x_opencti_color` — a
free hex from the database.

**Why the rule cannot be fully applied.** `ComboboxChips` builds every chip as:

```js
Chip, { label: ..., color: getChipColor?.(option) }
```

`Chip` does support system tones — `severity?: ChipSeverity` is
`"neutral" | "info" | "low" | "medium" | "high" | "critical" | "ee"` — and
`ComboboxChipsProps` is `ComponentPropsWithoutRef<"ul"> & { aria-label }`. So
there is **no path from an option to a `severity`**, and no per-chip control of
the label casing. `getChipColor` IS the free-hex DATA path by construction; the
library's own JSDoc calls it "DATA colour: a free hex … that comes from the data
rather than from the design system".

**What was applied.** The half that is expressible: `markingChipColor` in
`utils/edition` withholds the colour for `definition_type === 'TLP'`, so a TLP
chip falls back to its system tone and no free hex is ever painted for it. Other
markings and labels keep their data colour, which the decision does not touch.

**What the library needs for the rest.** One hook: a per-option tone on the
Combobox chip row — `getChipSeverity?: (option: T) => ChipSeverity` alongside the
existing `getChipColor`.

**Casing is NOT a library ask** (Sandy, corrected): the component renders the text
it is given, so uppercase TLP is a source-data rule, not a component capability.
Verified on the bench — the marking definitions already carry
`"TLP:GREEN"`, `"TLP:AMBER+STRICT"`, `"TLP:CLEAR"` etc. in uppercase, and
`convertMarking` maps `definition` straight to the chip label. Nothing to correct
at the source, and nothing to ask upstream.

A related dead prop was removed while checking this. `preserveCase` drove MUI's
`labelTextTransform={preserveCase ? 'none' : 'capitalize'}` — MUI capitalized chip
labels by default and this opted out. `ComboboxField` declared the prop and never
read it, and two mounts passed it believing it worked. The library applies no
transform at all, so the prop is gone rather than left lying. Consequence worth
knowing: every converted site that did NOT pass it used to have its chip labels
capitalized by MUI and now renders them as stored — which is the geometry
decision, applied.

**Status.** Per-option tone: owner **library**, **V2**, not before the 31st. TLP
chips are toneless until then, assumed.

**Removal test.** Put a TLP marking in an `ObjectMarkingField`: the chip carries
the TLP system tone with no `#hex` anywhere in its computed background. The
uppercase label is already true today.

## 52. `isOptionEqualToValue` takes (selected, option) — MUI passes (option, value)

**A migration trap, not a library defect.** Recorded because it is invisible in
review and silent at runtime.

From the bundle:

```js
isOptionEqualToValue(selected, option)   // library: SELECTED first
```

MUI's contract is `(option, value)`. Every identity function carried across from
MUI therefore has its arguments **reversed**.

**Why it hides.** The usual shape is symmetric — `a.value === b.value`,
`option === value`, `a.id === b.id` — and reversing symmetric arguments changes
nothing. Of ~20 identity functions in this migration, 17 were symmetric and
behaved correctly by luck.

**Where it bit.** Three were asymmetric, reading `.value` off the FIRST argument
only and tolerating a raw string in the second:

```js
(o, v) => o.value === (typeof v === 'string' ? v : v?.value)
```

With the arguments reversed and a string-valued field, `o` IS the string, so
`o.value` is `undefined` and the comparison never matches. Consequences, measured
on the real report edit drawer:

| | option row | chips after re-clicking it |
|---|---|---|
| before | `threat-report` — not marked selected | `["threat-report","threat-report"]` DUPLICATED |
| after | `threat-report*` — marked selected | none — TOGGLED OFF |

An option that is never "selected" cannot be deselected, so re-clicking appends.
`report.spec` "Report types" depends on exactly that toggle.

**Fixed** by deleting all three (`OpenVocabField`, `PlaybookFlowFieldActions` ×2):
`ComboboxField`'s default already unwraps whichever side is an object and is
order-agnostic. The prop's JSDoc now states the order and recommends omitting it.

**Suggestion to the library, low cost:** name the parameters in the exported type
— `(selectedValue: T, option: T) => boolean` rather than `(a: T, b: T) => boolean`
— so an IDE shows the order at the call site. Nothing else needed.

## 53. The button family's tone axis is missing `highlight`, `warn` and `success`

`Button` and `IconButton` are documented as the same two axes -- a `priority`
and a tone -- so a wrapper mapping one expects to map the other with one table.
It cannot, and the gap is wider than the asymmetry:

| | tones |
|---|---|
| `buttonVariants` | `default` `destructive` `ia` **`highlight`** |
| `iconButtonVariants` | `default` `destructive` `ia` |
| product needs | the above **plus `warn` and `success`** |

**Blocked today: 7 sites in 7 files, 6 of them behind an expression.**

| site | tone | |
|---|---|---|
| `StixCoreObjectContentFilesList:150` | `ee` | `color={isEnterpriseEdition ? 'primary' : 'ee'}` |
| `ItemCopy:122` | `success` | dynamic |
| `Alerts:178` | `success` | dynamic |
| `StixCoreObjectsSuggestions:341` | `success` | dynamic |
| `ConnectorWorkLine:154` | `success` | dynamic |
| `IndicatorDetails:90` | `warn` | dynamic |
| `DataTableToolBar:2519` | `success` | literal |

`ee` is live on an **IconButton**, which is exactly where `highlight` does not
exist -- so that site cannot be expressed even with a correct mapping table. My
first count of this said zero: the value sits inside a ternary, and a static
read of the attribute saw the identifier, not the branches. Anything counting
props this way under-reports every dynamic site.

That most of them are dynamic matters twice over. @sandy ruled that a control
whose engine can change between renders keeps MUI: it is remounted at the moment
of activation and loses keyboard focus. So these sites are pinned to MUI by
that ruling as well, and the missing tones are what makes the pin permanent
rather than a transitional state.

**Suggestion:** add `highlight` to `iconButtonVariants` so the two components
share one vocabulary, and add `warn` and `success` to both. The feedback tokens
already exist -- `Chip` carries the same severities.

## 54. `HeaderSearch` cannot yet carry OpenCTI's top-bar search

**Capability gap, one site — the site the component was built for.** Library
#189 added `HeaderSearch` as the Header's integrated search, and the intent was
that it retires this product's own composition
(`HeaderGroup grow="unbounded"` + `<SearchInput variant="topBar">`,
FDS-WORKAROUND #17 + #20). Attempted at pin `1f7c64c` and **parked**: three
things the top bar does have no expression in the API.

Read from `HeaderSearchProps` / `HeaderSearchMode` in the installed
`index.d.ts`, not from the changelog.

1. **The NLQ toggle is a split button.** `SearchInput.jsx:389-407` nests a
   second click zone inside the toggle — a caret with its own `onClick` and
   `stopPropagation` that opens the agent-selector menu, separated by a 1px
   rule. `HeaderSearchMode` is `{ value, icon, label, disabled? }` and renders
   one button per entry. The caret *could* be passed inside `icon` (it is a
   `ReactNode`), and that is exactly why this is parked rather than hacked:
   it would nest an interactive element inside a `<button>` — the
   `nested-interactive` axe failure the library itself avoided when it made the
   Select clear a flex SIBLING of the trigger rather than a child.
2. **No busy slot.** `isNLQLoading` renders `<Loader variant="inline" />`
   beside the field. Already recorded as #20 for `SearchField`; `HeaderSearch`
   inherits it.
3. **Modes carry rich tooltips, not names.** `label` is the accessible name.
   These three toggles show multi-sentence, conditional tooltips ("Ask Ariane
   isn't activated yet…", "No agent available for this action…", or the
   selected agent's name and description). An accessible name is not a place to
   put a sentence that changes with state.

**Status.** The top bar keeps its composition. #17 and #20 stay open.

**Removal test.** A `HeaderSearchMode` that can own a secondary action without
nesting it inside the toggle, plus a busy slot and a tooltip node. Then the
three toggles, the loader and the agent menu all move, and #17, #20 and this
entry close together.

## 55. The number stepper's default labels collide with short field names

**Not a defect — a default worth knowing about.** `isTypeNumber` ships two
buttons named `"Increase value"` and `"Decrease value"`. Accessible-name
lookups match by SUBSTRING in both Playwright (`getByLabel`, `getByRole`) and
Testing Library, so on any screen holding a field whose own label is `value`,
one lookup becomes three.

Found on OpenCTI's observable creation form, where the ICCID field is labelled
exactly `value`: `getByLabel('value')` went from one match to three — the field
plus both stepper buttons.

Fixed on the consumer side by constraining the lookup to the form control, which
is the right fix: renaming either side to dodge a substring match would be
coupling the two. The library already exposes `incrementLabel` /
`decrementLabel`, so a host that needs distinct names has them.

**Worth considering upstream:** defaulting to a name that carries the field's
own label — `Increase {label}` — would make the two buttons unique per field
and remove the class of collision entirely. Also note both defaults are English
strings in a product that translates every other control.

---

## 56. `ButtonGroupItem` cannot be a link, so half the icon groups cannot convert — RESOLVED (lib #193)

Raised during the night-2 visual pass, library pin `47baf69`.

**Needed.** The pass asks for the product's icon groups ("les iconbuttongroup
pourraient être convertie"). Two of them do not switch a value — they
*navigate*. `StixCoreObjectContentHeader` renders content / editor / mapping as
three router links, and `ContainerHeader` does the same for its four modes.
Both are written today as `<ToggleButton component={Link} to="editor">`, so
each item is an `<a href>`: middle-click opens a tab, the browser shows the
target on hover, and a screen reader announces a link.

**Today.** `ButtonGroupItemProps` extends `ComponentPropsWithoutRef<"button">`
and adds `value`, `icon` and a required `aria-label`. There is no `asChild`,
no `as`, and no Slot anywhere in the shipped `components/button-group/` build —
checked against the installed `node_modules`, not the types alone. The item is
always a `<button>`.

**Consequence.** Converting those two files would replace an anchor with a
button and push navigation into an `onValueChange` handler. That is not a
visual change with a workaround: it silently drops href semantics — no
middle-click, no open-in-new-tab, no hover target, and a different role in the
accessibility tree. Per the migration contract (a conversion that loses
function is listed with its reason rather than forced) both sites stay MUI, and
the pass's "iconbuttongroup" item is therefore only partly delivered.

**Ask.** Give `ButtonGroupItem` the polymorphism the rest of the family already
has — `asChild`, as `IconButton` has it, is the smallest shape that fits, and
lets the product keep `<ButtonGroupItem asChild><Link to="editor">…</Link></ButtonGroupItem>`
while the group keeps owning selection and roving focus. `Paper`'s `as` prop
would work too; `asChild` is preferred here only because the child is a router
component, not a tag name.

**Removal test.** `ContainerHeader` and `StixCoreObjectContentHeader` render
their items as anchors with a real `href`, under the library group, with no
local styling — and middle-click still opens a new tab.

### #56 — RESOLVED at pin `bd57527`

`asChild` shipped in lib #193, shaped exactly as the ask: the group keeps
selection and roving focus, the child keeps its `href`. `ContainerHeader` and
`StixCoreObjectContentHeader` are converted and their segments are real anchors
again — middle-click, open-in-new-tab, the hover target and Ctrl/Cmd-click all
verified present in the shipped implementation.

**One thing the entry did not anticipate, and it is not closed by this.** The
library clones `role="radio"` onto the anchor, so a screen reader now announces
"radio button, checked" where MUI's `ToggleButton` left the anchor its native
"link" role. The library documents this on the prop and leaves the question open
as `ButtonGroup.rfc.md` §9 Q9: whether a run of segments that NAVIGATE should be
a `role="group"` of links marked with `aria-current` instead of a radiogroup.

That is a design arbitration, not a defect, so it is not re-raised as a new
entry — but it is the reason this resolution is recorded with a caveat rather
than a clean tick. If the arbitration lands on links, both sites change again.
---

## 57. `.layer-N` does not re-declare the input backgrounds, so fields never follow their layer

Raised from a deployed-environment bug at pin `bd57527`: every form field in a
drawer or a dialog paints the layer-0 background.

**Needed.** The layer system is nesting depth (Figma node 5416-12183): page is
layer 0, a panel over it layer 1, a panel inside that layer 2. A drawer or
dialog is layer 2, and the designer's ruling is that a field on it reads
`#0c1527` — which is exactly `--bg-elevation-highlight-layer-2`.

**Today.** The library ships `.layer-0` … `.layer-3`, and each block
re-declares the elevation aliases — `--bg-elevation-default`,
`--bg-elevation-highlight`, `--bg-elevation-hover`, the borders. It does NOT
re-declare the three input backgrounds that alias them:

```css
--bg-input-default:  var(--bg-elevation-highlight);
--bg-input-disabled: var(--bg-elevation-disabled);
--bg-input-hover:    var(--bg-elevation-hover);
```

Those three are declared once, at the root. A `var()` inside a custom-property
declaration is substituted at computed-value time **on the element that declares
it**, so they resolve against the ROOT's elevation values — layer 0 — and a
`.layer-2` further down can no longer reach them.

**Measured** in a browser on the shipped build, not reasoned:

| context | `--bg-elevation-highlight` | `--bg-input-default` |
|---|---|---|
| root (layer 0) | `#13213e` | `#13213e` |
| `.layer-1` | `#182a4e` | `#13213e` |
| `.layer-2` | `#0c1527` | `#13213e` |
| `.layer-3` | `#13213e` | `#13213e` |

The input background is **constant across every layer**. That is the defect.

**Consequence.** The product compensates by re-declaring the same three aliases
on the element that carries the layer class, where they resolve against that
element's own elevation values (`src/utils/fdsLayer.ts`, `layerInputVars`).
With it, `.layer-2` yields `#0c1527` — the designer's value.

**Ask.** Move those three declarations into each `.layer-N` block. They are
already written as aliases; they are simply in the wrong scope. Only the three
backgrounds are affected — the rest of the input family aliases feedback and
text tokens, which are layer-independent and correctly left alone.

**Removal test.** Delete `layerInputVars` from the product; a field inside a
drawer still reads `#0c1527`.

## 58. `NavbarItem` shows its focus-visible border when a submenu closes under the pointer

**Reported** on #17656 by Archidoit, with a screenshot: hovering *Analyses*,
then moving the pointer slightly up, leaves the row "squared in blue". Same on
*Locations*. Those two are the first and the last item of the `knowledge`
group — the two rows whose upward neighbour is a `NavbarSeparator` rather than
another item.

**Today**, in the shipped build at pin `bd57527`:

- `NavbarItem` renders `focus-visible:outline-none
  focus-visible:border-filigran-brand-primary`, and the rule is present in the
  served `dist/index.css`.
- `--color-filigran-brand-primary` resolves to `var(--blue-400)` in dark mode,
  so that border is the blue square in the screenshot.
- `NavbarSubmenu` passes no `onCloseAutoFocus`, so the Radix primitive restores
  focus to the trigger when the flyout closes. Focus moved by script matches
  `:focus-visible`, so the row draws a keyboard-focus border after a purely
  pointer-driven interaction.

**Evidence level.** The chain above is read off the shipped build and matches
the reported symptom exactly; the trigger path itself has **not** been measured
in a browser. Worth doing before the fix is designed, because it decides
whether the ring should be suppressed on close or the close should not restore
focus at all.

**Consequence for the product.** None available. The class, the token and the
focus restore all belong to the library; the product neither styles the row nor
owns the flyout's focus behaviour. Per the migration contract this is reported
rather than patched locally — overriding a library focus ring in the product
would also be an accessibility regression for real keyboard users, who need it.

**Ask.** Keep the border for keyboard focus and drop it when the flyout closes
under the pointer — `onCloseAutoFocus={(e) => e.preventDefault()}` on the
submenu content, or the equivalent guard inside `NavbarSubmenu`.

**Removal test.** Hover a submenu parent, move the pointer up onto the group
separator: the row returns to its resting state with no border. Tab to the same
row: the border is still there.

---

## 59. No `Switch` precedent in the product, and `FormControlLabel` makes the swap unsafe

Raised while re-syncing `design-system/current` with master: `GlobalWorkflowSettingsCard`
arrived from master with a MUI `Switch` and the MUI regression gate flagged it.

**Why it is still on MUI.** The control is mounted as `FormControlLabel`'s `control`
element. `FormControlLabel` clones its child and injects `checked` and `onChange` into it,
so replacing the child with a library `Switch` — which does not accept those MUI-injected
props — drops the handler while the markup keeps looking right. No unit test and no gate
sees it. The product also has no other library `Switch` call site to copy a correct
mounting from.

**Ask.** A documented mounting recipe for a library `Switch` inside a label, or a library
`Switch` + label pair that owns its own labelling, so this hold can be lifted.

**Removal test.** Convert this site, then toggle "Update entities' statuses by name match":
the setting persists after a page reload.

## 60. A data-coloured `Chip` owns its wash, its label ink and its label size, so a caller can state none of them

`Chip` has two fill paths. With a tone (`entity`/`severity`) the label takes that
tone's ink. With a runtime `color` — the data-colour path — the source says the
fill becomes the inline wash and "the label and icon take the system's own ink
instead of the tone's". The label also carries the global Content/base size
(14px, node 2752-19169).

Both land on an inner `<span>`. The caller only reaches the root, so neither an
inline `style` nor a `className` can restore the colour or the size: a class on
the label beats an inherited value from the root.

**Where it bites.** OpenCTI's workflow status nodes drew their label in the
status colour at 12px before the Chip conversion (`StatusNode`, previous
implementation: `color: color`, `fontSize: 12`). After conversion the labels
render in system ink at 14px, and the nodes no longer read as coloured states.

**The wash is not overridable either.** The root style is composed as
`{ ...style, ...washStyle }` — the library's own wash is spread LAST, so a caller
passing `backgroundColor` has it silently replaced. A status node needs its fill
at 10% of the status colour; the wash is a different value.

**Workaround.** Two parts, both in OpenCTI:

- `StatusNode` stops passing `color` altogether. Without it the data-colour path
  never runs, no wash is composed, and the node states its own
  `backgroundColor`, `border` and `color` inline — the pre-conversion rendering.
- FDS-WORKAROUND #60 in `design-system-host.css` scopes `font-size`,
  `font-weight` and `color: inherit` to `.workflow-status-node span`, the inner
  label the root cannot otherwise reach.

It retires the day the label follows the data colour and the wash yields to a
caller-supplied background, or the day `Chip` exposes a label slot.


## 61. A layer's fields, hovers and borders are fixed colours, so a customer surface cannot carry them

**Reported** on #18468: under a customised theme the fields, the drawers and the
left-bar submenu kept the library's blue.

**Today.** Each `--<family>-layer-N` is a palette step (`var(--grayblue-600)`),
not a value relative to `--bg-elevation-default-layer-N`. A product that moves the
surface moves nothing painted on it: a field, a hover, a heading, a border stay
on the library's palette — or merge into the new surface. The same holds for
`--color-filigran-brand-secondary`/`-tertiary` against `-brand-primary`, the tonic
family against `-tonic-primary`, `--text-default-secondary`/`-disabled` against
`-primary`, and the body gradient's far stop against layer 0.

**Workaround.** `src/static/css/custom-theme-tokens.css` re-declares those members
as `color-mix()` of their root, under `fds-custom-<setting>` classes that only a
customised theme gets. The percentages are fitted to the library's own steps and
locked by `custom-theme-tokens.test.ts`.

**Ask.** Declare the members as relative colours of their root in `theme.css` —
`color-mix(in oklab, var(--bg-elevation-default-layer-1), var(--text-default-primary) 11%)`
or relative colour syntax — so a product sets the root and the family follows.
The library already does this for its `-transparency-N` variants.

**Removal test.** Delete `custom-theme-tokens.css` and its import, set a purple
paper on a custom theme: a drawer, the fields inside it and its header are all
purple, and a field still stands out from the drawer.


## 62. `Chip` cannot be a link, so a chip that navigates loses the new tab clicks

**Needed.** A chip that opens a page is a link to the user: Ctrl/Cmd-click,
middle-click and "open in new tab" must work, exactly as on navigation rows
(entry 2). OpenCTI's creator chips open the user page (`ItemCreators`).

**Today.** `Chip` renders a `<button>` when it has an `onClick` and a `<span>`
otherwise; it has no `href` / `to` prop and no `asChild`. Wrapping a static chip
in a router `Link` gives the right element but drops the interactive chip's
hover layer and focus ring, which only the `<button>` branch carries.

**Workaround.** FDS-WORKAROUND #62 in `ItemCreators.tsx`: the chip stays a
button and `navigationClickHandlers` (`utils/domEvent.ts`) reproduces the link
clicks: Ctrl/Cmd-click and middle-click (`onAuxClick`, passed through `Tag`)
open the page in a new tab, under the platform base path. "Open in new tab"
from the context menu stays unavailable.

Not a workaround: the deployed-count chip of the integrations cards and lines
(`DeployedCountChip`) uses the same handlers, but it sits inside a card or row
that is itself a link, and nested anchors are invalid HTML. It stays a button
whatever the library offers.

**Ask.** An `href` (or `asChild` that keeps the interactive body) on `Chip`, so a
navigating chip renders a real anchor with the interactive chip's states.

**Removal test.** At a pin where `Chip` can render an anchor: give the creator
chip the link, delete its `navigationClickHandlers` spread and the marker, and
confirm the chip is a `link` role whose `href` carries the base path.

## 63. `ButtonGroupItem` is a glyph-only square, so a filter whose segments carry a label and a count stays MUI

**Needed.** The managers card of Settings > Parameters filters its list by
status with three exclusive segments that read as the summary of the list:
"All 36", "Enabled 35", "Disabled 1". Each segment is a label plus a count, the
group is 36 px tall like the search field on the same row, and selection is
exclusive.

**Today.** Measured on the installed build (`@filigran/design-system` 1.1.0,
`components/button-group/ButtonGroup.mjs`): every item is a fixed `h-9 w-9`
square (36 x 36 px) whose only content is a `size-4` (16 x 16 px) glyph slot,
and `ButtonGroupItemProps` documents `icon` as "the item's only content" with
a required `aria-label` because "the item renders no text". `Tabs` carries a
label and a count (`TabsTrigger` `badge`), but its bar is 44 px tall and reads
as navigation inside a settings card.

**Workaround.** `SettingsManagers.tsx` keeps `ToggleButtonGroup` +
`ToggleButton` from MUI under two `fds:keep-mui` markers pointing here. The
theme already draws the group at 36 px (`MuiToggleButtonGroup` override), the
search beside it is the library `SearchField` at `md`.

**Ask.** A text item for `ButtonGroup` (label, optional count, same 36 px and
`sm` heights, same selected style and roving focus as the glyph items), or a
`SegmentedControl` that owns them.

**Removal test.** At a pin where a `ButtonGroup` item can render a label: swap
the two MUI imports for the library group, delete both markers, and check that
the three segments still read "All", "Enabled" and "Disabled" with their counts,
36 px tall on the search field's centre line.

**Also at.** `FilterValueVariableSwitch.tsx` (dashboard widget filters): the
"Fixed value" / "Variable" switch of a date, numeric or free text value is
specified with text segments. It uses the library group with two glyphs, each
named by its `aria-label` and a library `Tooltip` (marked `FDS-WORKAROUND`).
With a text item, drop the glyphs and the tooltips and show both words.

**Also at.** `WorkflowScopeSwitch.tsx` (Settings > Customization > Case-Rfi > Workflow): the
"Global" / "Request access workflow" switch of the workflow editor header. It uses the
library group with two glyphs, each named by its `aria-label` and a library `Tooltip` (marked
`FDS-WORKAROUND`). With a text item, drop the glyphs and the tooltips and show both words.

## 64. `MenuItem` has no destructive tone, so a Delete row cannot read as dangerous

**Needed.** A row menu that ends with a Delete command shows that row in the
danger colour, text and icon, after a separator. The Map configuration rows of
*Settings > Parameters* (`SettingsMapSource.tsx`) are the first library `Menu` in
the product to carry one.

**Today.** `MenuItem` takes `startIcon`, `endIcon` and `selected`, and no tone.
The button family already has one: `buttonVariants` and `iconButtonVariants`
both expose `destructive` (entry 53), so the design language knows the role and
only the menu row lacks it.

**Workaround.** FDS-WORKAROUND #64 in `SettingsMapSource.tsx`: the Delete row
sets its text colour inline from the theme's `palette.error.main`, and its icon
takes MUI's `color="error"`. Same marker on the workflow editor's edge menu
(`workflow/EdgeTypes/TransitionEdge.tsx`): its Delete connection row sets the
same inline colour, and its icon takes `className="text-icon-error"`.

**Ask.** A `destructive` tone on `MenuItem`, covering the text, the icon slot and
the hover state, named like the button family's.

**Removal test.** At a pin where `MenuItem` takes the tone: give both Delete rows
the tone, remove their `style` colour, the icon's `color` prop or class and the
markers, and confirm the row text and icon render in the library's destructive colour.

---

## 65. `SelectContent` cannot opt out of its portal, so a host that owns its own dismissal cannot see the click

`MenuContent` takes `portalled`, documented as "Render inside a portal (default
`true`). Set to `false` for hosts that clip or restyle portalled content (RFC
§4.2)". `SelectContent` takes no such prop: its source renders
`<SelectPrimitive.Portal>` unconditionally (`components/select/Select.js:267`),
and `SelectContentProps` declares only `children`. The same asymmetry holds for
`Combobox`. So two sibling components of the same library answer the same
question differently.

**Where it bites.** OpenCTI's nested filter groups (#12062) edit a group in a
panel that behaves like a complex select: it is mounted in a MUI `Popper` and
dismissed by a MUI `ClickAwayListener`. The panel renders a mode `Select`
(AND/OR), and each condition row inside it renders a `Combobox` (filter name) and
a `Select` (operator). Both dismissal systems are then in play, and the outer one cannot see
the inner one.

The failure is not the one a portal usually causes. `ClickAwayListener` already
forgives portals: it treats an event as inside when it bubbled through the React
tree, which a React portal does. What it cannot forgive is the gesture that
OPENS the select. Radix opens on `pointerdown` and calls `preventDefault()`, so
the content mounts mid-gesture; the `click` that follows is dispatched on the
common ancestor of the trigger and of the freshly mounted content. Measured in
the browser, that ancestor is the document element:

```
{ type: "click", targetTag: "HTML", pathTags: ["HTML", document, Window] }
```

An `<html>` target is outside the panel, carries no React tree, and matches no
DOM marker — every recognition strategy available to the host fails on it, which
is why a first attempt at listing the Radix markers
(`[data-radix-popper-content-wrapper]`, `[data-radix-select-viewport]`) never
worked and was removed rather than extended.

**Workaround.** FDS-WORKAROUND #65, split across two files: in
`FilterGroupPanelHost.tsx:101` the `ClickAwayListener` runs on
`mouseEvent="onPointerDown"` instead of the default `onClick`, so the decision
is taken while the target is still the trigger, inside the panel. Clicks
inside an already open portal keep relying on the library's own React-tree
rule. The chip that toggles the panel is excluded by ref containment in
`useFilterPopoverAnchor.ts:92-102` (`handleClickAwayPanel`), since moving to
`pointerdown` would otherwise let the panel close and its own click reopen it.

The cost is a semantic one the product accepts here but would rather not spread:
a gesture started outside the panel and released inside it now dismisses.

It retires the day `SelectContent` accepts `portalled`, at which point the row
renders `portalled={false}`, the content lives inside the panel, and the host
needs no dismissal special case at all.

**Removal test.** Pass `portalled={false}` on the mode `Select` of
`FilterGroupPanel` and on the operator `Select` of `FilterRow`, then delete all
three parts of the compensation: the `mouseEvent="onPointerDown"` on the
`ClickAwayListener` and the `FDS-WORKAROUND #65` comment above it in
`FilterGroupPanelHost.tsx:100-101`, and the `chipRefs` containment check in
`handleClickAwayPanel` in `useFilterPopoverAnchor.ts:92-102`. On a list with a
filter group holding at
least one condition, the panel must stay open while opening the mode select, the
filter-name select, the condition select and a value autocomplete;
it must close on a click anywhere else on the page; and the `{n} rules` chip
must still close it in one click, without reopening. The entry closes only when
that passes against a named pin.

---

## 66. `Chip` accepts one `label` node and one click target — it cannot carry a filter chip's composite content

**Needed.** OpenCTI's filter line (`FilterChip.tsx` /
`FilterChipLine.tsx` /  `FilterValues.tsx`) renders one chip per applied
filter, and each chip is not a single label: it has an independently
clickable key (`Entity type =`, opens the value popover), one or more
independently clickable values (each toggles its own local AND/OR mode via a
separate control, or is itself a link), and a shared delete affordance. A
`regardingOf`/`dynamicRegardingOf` filter nests a further AND/OR pair of
sub-filters inside the same chip, each with its own key and value again.

**Today.** Measured from the installed build
(`node_modules/@filigran/design-system/dist/components/chip/Chip.mjs`):
`label` is rendered as a single `<span>{label}</span>` — it accepts a
`ReactNode` so it does not literally have to be a string, but the component
gives that node exactly one behaviour: the whole label is either inert (no
`onClick`) or the whole label is the one clickable target, rendered as a
single `<button>` wrapping it. There is no second slot and no way to attach a
handler to only part of the label. `onDelete` is the only other interactive
region the component knows about, and it is fixed to a trailing icon-button.

**Consequence.** A caller can render arbitrary nested content inside `label`
(and OpenCTI's `FilterValues` does, for the tooltip variant), but the moment
any piece of that content needs its own click handler distinct from the
chip's, `Chip` cannot express it — nesting a second interactive element
inside `label` produces invalid `<button>`-in-`<button>` markup and an
accessible name that swallows the whole subtree, which is worse than not
using the library component at all. `FilterChip.tsx` is therefore a
purpose-built replacement, not a stopgap: its own docstring already states
the reason ("Deliberately NOT a design-system `Chip`, and not a MUI one
either: a chip carries a text label, whereas what sits here is a small
composition where several parts are their own target"). Confirmed here
against the actual shipped component so the gap is recorded rather than
re-derived by the next person who wonders why filters do not use `Chip`.

**Ask.** A composite/slotted variant — e.g. `Chip` accepting `children`
instead of (or alongside) `label`, each child free to carry its own
`onClick`, with the root staying the non-interactive (or `role="button"`)
container that owns the box, tone and delete affordance. Short of that, at
least documenting that `label` is a single interactive region so a consumer
does not discover the nested-button trap by shipping it.

**Removal test.** Not applicable while the gap stands: `FilterChip.tsx` stays
a permanent product component, not a migration workaround with a retirement
condition. If the library ever ships a multi-target chip, the test is that
`FilterChipLine.tsx` can render its key, its values and its local-mode
toggles as children of one library `Chip` instance, with each keeping its own
click handler and the accessible name of each staying scoped to its own
content (not the whole chip's).

---

## 66. `ComboboxChips` has no per-chip slot, so a multi-value field cannot carry a between-chips control or a locked chip

**Needed.** OpenCTI's filter value editor (`FilterEntityAutocomplete.tsx`, the
default value field of every nested filter-group row and of the filter chip
popover) is a multi-select whose chip row carries two things the library
`Combobox` cannot express:

- a clickable AND/OR toggle rendered **between** two consecutive chips, which
  flips the local mode of the filter (`handleSwitchLocalMode`);
- a **locked chip**: when the filter must keep one value (the relationship type
  of a `dynamicRegardingOf` filter that has a dynamic filter), that single chip
  is `disabled`, has no delete affordance and carries a tooltip explaining why.

**Today.** Measured from `@filigran/design-system` (installed 1.1.0, pinned
1.2.0 in `package.json`): `ComboboxChips` is `ComponentPropsWithoutRef<"ul"> &
{ aria-label }`, it builds every chip itself and exposes no `renderChip`, no
separator slot and no per-chip `disabled`/`tooltip`. `isOptionDisabled` only
disables a **row** of the panel, not the chip of an already selected value.

**What is no longer a blocker.** The previous reason recorded for keeping MUI
here, "no search-scope `endAdornment`" (#155), is closed: `ComboboxField`
declares `adornment`, and `getChipColor`, `groupBy`, `renderOption`,
controlled `inputValue` / `onInputChange` (server-side search) and
`closeOnSelect` cover the rest of this field. The two items above are the only
remaining blockers.

**Workaround.** `FilterEntityAutocomplete.tsx` stays on MUI `Autocomplete` +
`TextField` (`fds:keep-mui gap #66`), with the FDS `Chip` in `renderTags`. Its
height matches the 36px of the library `Select` / `Combobox` field: `sx` only
zeroes the small Autocomplete's 6px vertical root padding, so the field rests on
the theme's `MuiOutlinedInput` `minHeight: 36` instead of its content (~37px
empty without it).

**Ask.** Either a `renderChip(option, state)` (or `chipAdornment` / `separator`)
render prop on `ComboboxChips`, free to return a `Chip` with its own `disabled`
and a `Tooltip`, plus a slot between chips; or a documented per-chip
`disabled` + tooltip and a `ComboboxChipsSeparator`.

**Removal test.** Replace the `Autocomplete` by `Combobox` with `multiple`,
`adornment={<SearchScopeElement …/>}`, `inputValue` / `onInputChange` gated on
`meta.cause === 'type'` and `renderOption={FilterEntityOption}`. On a list with
a filter holding two values, the AND/OR toggle must appear between the chips and
flip the filter mode; on a `dynamicRegardingOf` filter that has a dynamic
filter, the relationship-type chip must stay, be non-deletable and show its
tooltip; and the field must be 36px high empty and with chips. Then delete the
`sx` padding override and the `fds:keep-mui` markers in the file.

---

## 67. `Button` and `IconButton` always paint a box, so a control whose content *is* the target stays a bare `<button>`

**Needed.** Fixing the `jsx-a11y` click-handler violations (#16818) turned
four clickable non-interactive elements into real buttons. In each, the
control's content is the visual, and the button must add no box of its own:
- `TruncatedRawValue` — a truncated raw value, clicking it opens the full
  value: as pre-wrapped code (`code` variant), or as a single line cut with an
  ellipsis in the History and Audit tables (`text` variant, a button only once
  the value overflows).
- `MarkdownDisplay` — a markdown image, clicking it opens the preview.
- `SearchInput` — the caret half of the AI search split control: a narrow
  zone sharing one pill with the MUI `ToggleButton` beside it (hover tint,
  focus ring, divider), and opening the agent picker.
- `FilterIconButtonGlobalMode` — the and/or between the filters and groups of
  a filter line, drawn as the operator badge of the filter chips (monospace,
  tinted, 4px radius); clicking it switches the mode.

**Today.** Measured from the installed build (`@filigran/design-system` 1.2.0,
`components/button/Button.mjs` and `components/icon-button/IconButton.mjs`):
`Button` fixes its height per size (`h-6` / `h-9`) with horizontal padding,
and every priority paints a fill or a border; `asChild` keeps those classes
on the child. `IconButton` is a fixed square (24 or 36 px) with its own fill
and focus ring. None has an unstyled variant.

**Workaround.** FDS-WORKAROUND #67 at the four sites: a native
`<button type="button">` reset to no border, padding or background, keeping
the content's own layout (the and/or keeps the operator badge's own padding
and tint). Each is a real, focusable, keyboard-operable
control.

**Ask.** A bare variant of `Button` (or a `ButtonBase` / `Pressable`
primitive) that owns only the semantics and the focus ring: no height, no
padding, no fill. That would cover content-as-control cases like these, and
split controls built from two halves of one pill.

**Removal test.** At a pin with that variant: replace the four
`<button>`s, delete their reset styles and the markers, and check that the
truncated code value keeps its whitespace and wrapping, the truncated text
value its single line and ellipsis, the image keeps its size,
the caret still reads as one pill with the AI toggle (idle, hover, focus),
and the and/or still matches the filter chips' operator badge.

## 68. A disabled `Button`, `IconButton`, `Select` or `Checkbox` cannot trigger its own tooltip, so the reason it is disabled needs a focusable wrapper

**Needed.** Several places explain a disabled control in its tooltip: the
integration catalog says why Deploy is disabled (an incompatible platform
version), the graph toolbar names each tool, disabled ones included, and the
widget editor says why a time series breakdown locks a control: the buttons
adding a dataset to a broken down widget, the Distinct checkbox of a broken
down audits widget, and the breakdown controls of a widget with several
datasets or counting distinct values.
The tooltip must reach mouse users on hover and keyboard users on focus,
which is the WAI-ARIA APG pattern for this case ("Focusability of disabled
controls"): a control marked `aria-disabled` that stays focusable and
hoverable, and simply does nothing when activated.

**Today.** Measured from the installed build (`@filigran/design-system` 1.2.0,
`components/button/Button.mjs` and `components/icon-button/IconButton.mjs`).
Without `asChild`, a disabled `Button` renders a native `disabled`
attribute: no focus, no pointer events, so the tooltip trigger never
fires. With `asChild`, it renders `aria-disabled` and stays focusable, but
its `data-[disabled]:pointer-events-none` class still removes hover, so the
tooltip only opens from the keyboard. `IconButton` passes `disabled`
through to the native attribute, with `disabled:pointer-events-none`, and
has no `aria-disabled` mode at all. Re-measured at 1.3.0 for the two
controls the widget editor adds (`components/select/Select.mjs`,
`components/checkbox/Checkbox.mjs`): the `SelectTrigger` and the `Checkbox`
root are native buttons passed `disabled`, with `disabled:pointer-events-none`,
and neither has an `aria-disabled` mode. No mode works as a tooltip trigger on
its own.

**Workaround.** FDS-WORKAROUND #68 at six sites, where the disabled
control sits in a focusable `<span>` or `<div>` (`tabIndex={0}`) that takes
the hover and the focus for the tooltip:
- `DisabledReasonTooltip`, around the library `Button` of the Deploy
  actions in `AvailableIntegrationLine`, `IngestionCatalogConnectorHeader`
  and `IngestionCatalogCardDeployButton`.
- `GraphToolbarItem`, around every disabled graph toolbar tool. It renders
  the library `IconButton` and `Tooltip`, which hit this same gap, so the
  span stays: it carries `role="button"`, `aria-disabled` and the disabled
  reason.
- `WideControl` (`ToolbarParts`), around a wide toolbar control (a select,
  a combobox) that has a disabled reason, in the same way: the span carries
  `role="button"`, `aria-disabled`, the label and the reason, and the field
  inside it is `inert`.
- `WidgetCreationDataSelection`, around the add-dataset buttons of a broken
  down widget: the library `IconButton` (entities) and `Button` (audits) in a
  span each, and the two relationships `Button`s in one div. They render
  through `@common/button`.
- `WidgetCreationParameters`, around the disabled Distinct `Checkbox` of a
  broken down audits widget.
- `WidgetBreakdownSelection`, around the breakdown controls (the field
  `Select`) of a widget with several datasets or counting distinct values.

Except in `GraphToolbarItem` and `WideControl`, the wrapper is a focusable element with no role,
which `jsx-a11y/no-noninteractive-tabindex` flags and is disabled there. At
every site the Tab stop lands on that wrapper, not on the control.

**Ask.** A disabled mode of `Button`, `IconButton`, `SelectTrigger` and
`Checkbox` that renders `aria-disabled` instead of `disabled`, keeps focus
and pointer events, and blocks activation in JavaScript, for example a
`focusableWhenDisabled` prop. That would make the control itself the tooltip
trigger.

**Removal test.** At a pin with that mode: pass the disabled state through
it on the three Deploy buttons, on `GraphToolbarItem`, on a disabled wide
toolbar control (`WideControl`), on the add-dataset
buttons and the Distinct checkbox of a broken down widget and on the
breakdown field select of a widget with two datasets; delete the wrappers
with their markers and eslint-disable, and check that the tooltip shows on
hover and on keyboard focus, that the screen reader announces the control as
disabled, and that a click, Enter or Space does nothing (the select does not
open, the checkbox does not toggle). In the graph toolbar, also check that
each tool keeps its size and alignment, which the span's `inline-flex` holds
today; in the widget editor, that the add buttons keep their full width,
which the span's `flex: 1` holds today.

---

## 69. `Chip` has no muted state that stays clickable, so a dashboard variable no widget uses is dimmed by hand

**Where.** `DashboardVariableChip.tsx` (dashboard variables bar). A variable that
no widget references must read as inactive (it still has to open its value
input, so the user can change it) and explain itself in a `Tooltip`.

**Gap.** The only muted state of `Chip` is `disabled`, which is non-interactive:
the click that opens the value popover would be lost. There is no tone between
`neutral` and `disabled`.

**Workaround.** The chip is wrapped and the wrapper carries `opacity: 0.6`
(`UNUSED_OPACITY`, marked `FDS-WORKAROUND`).

**Ask.** A `muted` (or `tone="subtle"`) prop on `Chip` that lowers the label and
fill contrast but keeps the chip a focusable, clickable `<button>`.

**Removal test.** Replace the wrapper opacity by the prop: the chip of an unused
variable must still open its popover on click and keep its hover tooltip.

---

## 70. `Menu` opens only from a trigger element, so a context menu at the pointer needs a hidden one

**Needed.** The graphs open a context menu where the reader right-clicks an
entity, a relationship or the empty canvas (and from the keyboard with
Shift+F10 or the context-menu key), with the sections, submenus, shortcuts and
disabled reasons of the toolbar's "More actions" menu.

**Today.** Measured on the installed build (`@filigran/design-system` 1.1.0):
`Menu` wraps the Radix dropdown menu and positions `MenuContent` against its
`MenuTrigger` element only. The library has no context-menu component and no
way to anchor a `Menu` at a point.

**Workaround.** `GraphContextMenu.tsx` renders a controlled `Menu` whose
`MenuTrigger` is a one-pixel, `aria-hidden`, non-focusable span placed at the
pointer inside the graph container, under one `FDS-WORKAROUND #70` marker.
`onCloseAutoFocus` gives the focus back to the element that had it, as the
trigger cannot take it.

**Ask.** A `ContextMenu` (the Radix context menu, with the `Menu` item
components) or an `anchor` point on `Menu`, both opening from the keyboard.

**Removal test.** At a pin with either: replace the hidden trigger by the
library anchor, delete the marker, and check that a right click on a node of a
report graph opens the menu at the pointer, that Shift+F10 opens it for the
entity of the keyboard list, and that Escape gives the focus back.

---

## 71. `Dialog` is always modal, so a form embedding the product's MUI filter editor cannot use it

`Dialog` omits Radix's `modal` prop (`Omit<…DialogPrimitive.Root…, "modal">`):
it is always modal. A modal Radix dialog sets `pointer-events: none` on `<body>`
and traps the focus inside its content. Anything portalled outside of it is
then neither clickable nor focusable.

**Where it bites.** The dashboard variables dialog edits the rule of a variable
restricted by filters with the shared filter editor (`Filters` +
`FilterIconButton`), the one of the widget editor. Its key picker is a library
`Combobox` and works, but the value of a filter is chosen in `FilterChipPopover`,
a MUI `Popover` portalled to `<body>`: inside the library `Dialog` it does not
open in a usable state. Rendering the MUI popover inside the dialog content is no
way out either: the content is centred with a `translate`, which offsets a
fixed-positioned popover.

**Workaround.** FDS-WORKAROUND #71: `DashboardVariableDialog.tsx` goes back to the
MUI wrapper `@common/dialog/Dialog`, as the widget editor (`WidgetUpsert.tsx`),
and its `Dialog` adoption is removed from `migration-state.json`. The deletion
dialog of a variable, which embeds no filter, stays on the library `Dialog`.

**Ask.** Either a non-modal option on `Dialog`, or the product's filter editor
moving to library floating surfaces (the value popover first).

**Removal test.** Back on the library `Dialog`, create an entity variable, choose
*By filter*, add a `Label` filter: the value popover opens, a label can be searched
by typing and picked with the mouse, and the dialog stays open.

---

## 72. `ComboboxChips` keys its chips by label, so two values sharing a label break the chip row

`ComboboxChips` renders `engine.selectedValues.map(…)` with
`key = engine.getOptionLabel(option)` (`components/combobox/Combobox.mjs`). Two
selected values with the same label get the same React key.

**Where it bites.** The values of a dashboard variable restricted to a selection
are ids whose labels resolve after the field mounts: every chip is labelled
`Loading` meanwhile, and React left stale `Loading` chips next to the resolved
ones once the labels arrived. Two deleted entities (both `Restricted`) or two
entities of the same name hit the same defect.

**Workaround.** FDS-WORKAROUND #72: `SelectionValuesInput.tsx` numbers a label
already taken (`benign`, `benign (2)`).

**Ask.** Key the chips by position, or by a `getOptionKey` the host provides.

**Met again, 2026-12-02:** the linked-entity filter of the investigation matrix
(`MatrixLinkedEntityPanel.tsx`) picks entities by id and shows them by name. Two
picked entities of the same name (an intrusion set and a threat actor both called
`APT28`) got the same chip key: React warned, and could duplicate or drop a chip
when the picks changed. The filter itself stayed right, since it keeps ids.
FDS-WORKAROUND #72 there: a name shared by another linked entity gets its type
(`APT28 (Intrusion Set)`, `APT28 (Threat Actor Group)`), and a number only when
the type is shared too (`linkedEntityLabels` in `matrixFilters.ts`). A number
alone (`APT28 (2)`) would hide which entity is which. Closes with the same
library fix.

**Removal test (matrix).** Drop `linkedEntityLabels`; pick an intrusion set and a
malware of the same name, remove one chip: exactly one chip left, no React key
warning.

**Removal test.** Drop the numbering; select three labels, two of the same name,
switch the restriction mode away and back: exactly three chips, no `Loading` chip
left once the labels resolve.

---

## 73. There is no `Stepper`, so the bootstrap wizard draws its steps with the MUI one

**Needed.** The bootstrap wizard (`ConfigPresetWizardStepper.tsx`) shows where the
administrator is in the import: welcome, upload, selection, progress, result. It
needs the steps in order, the current one marked, and the finished ones ticked.

**Today.** The library has no stepper or progress-steps component (`ProgressBar`
is a single bar, `Tabs` are free navigation, not an ordered flow).

**What the product did.** It uses the MUI `Stepper`, as the priority rule allows
when the library does not ship the component. Nothing is forked or worked
around inside the library; this entry is the record the rule asks for.

**Ask.** A `Stepper` with `activeStep`, completed and disabled steps, a label per
step and both orientations.

**Removal test.** The wizard imports `Stepper` from the library, and
`ConfigPresetWizardStepper.tsx` no longer imports from `@mui/material`.

---

## 74. There is no collapsible row, so the selection and the results draw their sections by hand

**Needed.** The export drawer, the import preview and the import results list
their items in groups, then types, each with a checkbox or a title, a chevron that
shows or hides what is below it, and a count. A screen reader must hear which
section a chevron opens.

**Today.** The library has no `Accordion` or `Collapsible`. A section is a
`Checkbox` (or a `Text`) next to an `IconButton`, with the content shown or not.

**What the product did.** `ConfigPresetExpandableRow` (in
`ConfigPresetSelectionAccordion.tsx`) and `ConfigPresetResultGroups.tsx` draw the
rows by hand, with `aria-expanded`, `aria-controls` and a label that names the
section. The rule is the same as for entry 73: MUI is the fallback, and the gap is
recorded.

**Ask.** A collapsible section with a header slot (a checkbox, a title and
actions), the open state controlled or not, and the `aria-expanded` /
`aria-controls` wiring built in.

**Removal test.** Both files render the library component, and a screen reader
reads each chevron with the name of its section without the product setting it.

---

## 75. `Alert` paragraphs keep the browser margins, so a compact banner needs a scoped reset

**Needed.** Ingestion health banners (connector and feed detail pages, deployed
integrations page): one-to-three line alerts stacked above the page content,
which must stay as short as the library's Alert frame intends.

**Today.** Measured on the installed build (`@filigran/design-system` 1.1.0):
`Alert` renders its `title` and `description` as `<p>` elements
(`title-xs` / `content-compact` classes) and the library ships no preflight, so
both `<p>` keep the user-agent block margins. Neither the component nor its
`className` reaches those inner paragraphs, and there is no prop to reset them.

**Workaround.** `IngestionHealthBanner.tsx` wraps the `Alert` in a `Box` whose
`sx` sets `'& p': { margin: 0 }`, under one `FDS-WORKAROUND #71` marker.
Several detail lines are passed as `display: block` spans inside the
`description` (a `<p>`, so no block children).

Every other `Alert` of the product hits the same margin — first seen on the
investigation enrichment review (`InvestigationEnrichmentExpandEmpty.tsx`), where
a title and a description stood a full line apart. FDS-WORKAROUND #75:
`design-system-host.css` zeroes the margin of `p.title-xs.text-alert` (only the
Alert's title carries `text-alert` in the installed build) and of the
`p.content-compact` that follows it, for every `Alert` at once. It makes the
banner's `Box` wrapper redundant for the margin.

**Ask.** Zero the margins of the Alert's own paragraphs library-side (an
`m-0` on the two `<p>`), and accept a node list for `description` rendered as
block lines.

**Removal test.** At a pin where the paragraphs carry no margin: delete the
`Box` wrapper, the host rule and their markers, and check that a banner with a
title and one description line is no taller than the Alert frame (padding plus
the two lines).

---

## 76. `Switch` labels its control in 12px, smaller than the MUI switches of the same step, and has no info slot

**Needed.** The parameters step of the widget editor (`WidgetCreationParameters.tsx`)
lists its options as MUI `Switch`es in `FormControlLabel`s ("Stacked", "Display
legend", ...). The time series breakdown settings (`WidgetBreakdownSelection.tsx`)
add one more, "Include Other", with the library `Switch`, and explain it as the
dialog explains its other fields: an info icon next to the label.

**Today.** Measured on the installed build (`@filigran/design-system` 1.3.0,
`components/switch/Switch.mjs`): the `label` is a `content-compact-medium` span,
`--text-content-compact-medium: var(--text-2)`, 12px. The MUI labels of the same
step are `body1`, `0.9rem` in this product's theme (`ThemeDark.ts`,
`ThemeLight.ts`), 14.4px. Nothing sizes the label: `wrapperClassName` styles the
outer `<label>`, not its text. And unlike `Input` (`infoTooltip`) or `SelectLabel`
(`hasInfoIcon`, a decorative glyph), `Switch` has no slot for an info control:
anything passed in `label` sits inside the `<label>`, and a click on it toggles
the switch.

**What the product did.** Nothing is worked around. "Include Other" keeps the
library size, and the other switches stay MUI (entry 59 holds their migration):
the two sizes side by side are the gap this entry records. The info `IconButton`
and its `Tooltip` sit next to the `Switch`, outside its `<label>`, as the info
icon of the dataset label does in `WidgetCreationDataSelection.tsx`.

**Ask.** A decision on the size of a switch label: either a text size the
product can match to its other form labels, or 12px everywhere, which entry 59's
migration would then bring to the other switches. And an `infoTooltip` slot, as
on `Input`, rendered outside the `<label>`.

**Removal test.** Once every switch of the step is a library one (entry 59), all
their labels read at one size. With an `infoTooltip` slot, the info icon of
"Include Other" moves into it, still opens its tooltip on hover and focus, and
a click on it does not toggle the switch.

---

## 77. The number stepper throws on `step="any"`, so a free decimal field has dead arrows

**Needed.** A decimal custom field (`CustomFieldsInput.tsx` on the entity forms,
`EntitySettingCustomFields.tsx` for its default value) accepts any number, as the
EPSS score does: `0.125` or `0.005` must be valid. Only `step="any"` lets the
browser accept every value: with `step="0.01"`, `0.125` is a step mismatch, and a
form submitted natively (`CoverageDetailsStep.tsx`) refuses `0.005`.

**Today.** Measured on the installed build (`@filigran/design-system` 1.4.0,
`components/input/Input.mjs`): the stepper buttons and ArrowUp / ArrowDown call
the native `node.stepUp()` / `node.stepDown()`. The HTML spec makes both throw an
`InvalidStateError` when the element has no allowed value step, which is the case
of `step="any"` (checked in Chrome: `stepUp()` throws, the value is unchanged).

**What the product did.** Nothing is worked around. Both decimal inputs use
`step="any"`: typing a value works, the arrows do nothing and log the error.

**Ask.** With `step="any"`, step the value by hand (by 1, the native default
increment) instead of calling `stepUp()` / `stepDown()`, or catch the error and
do so.

**Removal test.** On a decimal custom field holding `0.125`, a click on the up
arrow sets `1.125` and logs no error.

---

## 78. A clearable `Select` with a value is narrower than its own trigger, so a flex row overlaps it

**Where it bit.** The dashboard preset selector (`DashboardPresetSelector.tsx`)
is a clearable `Select` followed, in a flex row, by the *Save as preset* button
and the rename and delete icon buttons. As soon as a preset is selected the
button's icon is drawn under the trigger's chevron: the row has lost 24px, the
32px the library takes minus the row's 8px gap. Measured at library `1.3.0`.

**What the library does.** `SelectTrigger` (RULE-12, `Select.rfc.md` §6.1)
renders the clear control as a flex *sibling* of the trigger, pulled back over
it with `-ml-14` (56px) for a `sm` `IconButton` of `w-6` (24px). The wrapper
`span.flex` therefore measures trigger width + 24 − 56 = trigger − 32px, and the
trigger's last 32px (the `size-6` chevron box and its `pr-2`) overflow the
wrapper. In a block layout nothing follows, so nothing shows; as a direct item
of a flex row, the next sibling starts 32px inside the trigger. The wrapper is
rendered unconditionally, but the shortfall only exists while `canClear` is
true (a value, not disabled), so the row jumps by 32px when a value is set or
cleared.

**What the product did.** The `Select` sits in an `inline-flex` span that pads
its right by 32px exactly when the library shows the clear control (a value,
not disabled), mirroring `canClear`. Marker `FDS-WORKAROUND #78` on the span;
`DashboardPresetSelector.test.tsx` locks the padding in the three states.

**Asked.** Keep the clear control inside the trigger's box so the wrapper hugs
the trigger: either give the wrapper the trigger's width (`w-fit` on the wrapper
with the trigger `w-full`, the clear absolutely positioned in that wrapper), or
make the negative margin equal to the control's own width plus the reserved
`pl-6`, so the wrapper ends at the trigger's right edge. The RFC's flex-row
trap note describes a wrapper that is too wide; this is the same wrapper being
too narrow.

**Removal condition.** The wrapper rendered by `SelectTrigger` with `clearable`
and a value measures the same width as its trigger button (compare
`getBoundingClientRect().width` of the trigger and of its parent). When it
does, drop the span and the test case.

**Status in this product.** No workaround left: the unified dashboard context
bar (issue 18808) replaced the preset `Select` with a `Menu` pill, so the span
and its test case are gone. The library gap itself stands for any clearable
`Select` placed in a flex row.

---

## 79. `Menu` needs its own trigger, so one menu shared by hundreds of cells cannot convert

Raised by the investigation tactics matrix (matrix view and frequency heatmap),
measured against the installed `@filigran/design-system` 1.2.0 types.

**Needed.** In the ATT&CK matrix, clicking a technique cell opens a menu (*View*,
and *Add* on the screens that can add). A matrix holds several hundred cells, so
the screen keeps **one** menu and moves it: `AttackPatternsMatrixColumns.tsx`
stores the clicked cell as `anchorEl` and the technique as
`selectedAttackPattern`, and renders a single MUI `Menu` anchored to that element.
Each cell is also the trigger of its own `Tooltip` (the linked-entities list) and
is a native `<button>` that the keyboard activates with Enter.

**Today.** `Menu` is a Radix dropdown: `MenuTrigger` is the element that opens the
menu and must be rendered inside the `Menu` root, "always meant to be used with
`asChild` around a real library component". `Menu` takes a controlled `open` and
`onOpenChange`, and no anchor: there is no `anchorEl`, no virtual or detached
trigger and no `MenuAnchor` part. A menu cannot be positioned on an element
that is not its own trigger.

**Workaround.** None in the library; the screen stays on MUI `Menu` and
`MenuItem` (existing imports, no new one). Converting would mean one `Menu` root
per cell, each wrapping a cell that already carries a `TooltipTrigger asChild`
and the `handleOpen` click, so several hundred roots, and the shared selection
state would be lost.

**Ask.** A way to open a `Menu` from an element it does not wrap: an `anchor`
(element, ref or `{ x, y }` rect) prop on `Menu` or `MenuContent`, or a
`MenuAnchor` part, as Radix `Popper` already offers underneath. Opening from a
click on a cell would then be `open` plus the clicked element.

**Related.** #70 asks for the same anchor for the graph context menu at the
pointer; one `anchor` on `Menu` would close both.

**Removal test.** At a pin where `Menu` can anchor to an arbitrary element:
replace the MUI `Menu` in `AttackPatternsMatrixColumns.tsx` by the library one
anchored to `anchorEl`. On the investigation matrix, a click and the Enter key
on a cell must both open *View* next to that cell, and *Add* must stay on the
report and entity matrices, with one `Menu` root in the DOM.

---

## 80. The flame icon of the heatmap toggle has no library mapping

Raised by the same screen. The matrix toolbar toggles a frequency heatmap with an
icon button that shows a flame.

**Needed.** A flame glyph for the heatmap toggle.

**Today.** `Icon` has no flame, fire or heat name. The design handoff has one:
`icon-mapping.json` lists `custom/fire` with `lucideName: null` and
`status: "no-lucide"`, so it is a custom drawing that the library does not
ship as a component or an `Icon` name.

**Workaround.** The toggle is a library `IconButton active` and its glyph is
MUI's `LocalFireDepartmentOutlined`, passed through the `icon` slot (an existing
dependency; no new MUI component is imported). Every other glyph of that
toolbar is a library `Icon`.

**Ask.** Ship `custom/fire` as a library icon (an `Icon` name, or a custom icon
export next to `Icon`), so a product does not mix a MUI glyph into a library
button.

**Removal test.** At a pin where the icon exists: replace the
`LocalFireDepartmentOutlined` import in
`workspaces/investigations/matrix/InvestigationMatrixToolbar.tsx` by the library glyph
and confirm that the heatmap toggle still shows it at the same size, in both
themes, in the off, on and disabled states.

---

## 81. There is no data-visualisation colour scale

Raised by the same screen. The heatmap colours each technique by how many
entities of the investigation use it, from low to high, and draws a legend of
that scale.

**Needed.** An ordered, sequential scale for data (five steps, low to high) whose
steps keep a readable label in the light and dark themes, plus the rule that
says how to use it. The heatmap needs a label of one ink on every step, at least
4.5:1, and the cell borders at least 3:1.

**Today.** The library ships the colour families (`--yellow-300`, `--yellow-400`,
`--orange-400`, `--orange-500`, `--red-400`...) and the semantic roles
(`--border-elevation-default`...), and no scale: no token names a data step and
no ordering is defined.

**Workaround.** `heatScale.ts` picks five existing family tokens in order, as
`var(--...)` references and no hex, and fills the cells with the solid token.
The `--black-1000` label is 5.6:1 or more on every step, in both themes. (The
second step and the label ink are substitutes: see #82.) The product defines
the scale; it does not invent a token value.

**Ask.** A sequential data-visualisation scale in the tokens (for example
`--dataviz-seq-1` to `--dataviz-seq-5`), with a value per theme designed in Figma
so that one label ink holds 4.5:1 on every step, and a line in the design
guidelines on how a product draws the legend.

**Removal test.** At a pin where the scale exists: replace `HEAT_STOPS` in
`heatScale.ts` by the library tokens, and confirm the label contrast (4.5:1) on
every step and the border contrast (3:1) in both themes, by the same manual
check as the heatmap review.

---

## 82. Primitive tokens in `theme.css` are missing from the compiled `dist/index.css`

Raised by the same screen, after a review found three colours that never
resolved in the browser.

**Needed.** Every primitive colour token the library publishes is usable as
`var(--token)` once the product loads the library stylesheet. The product loads
only `@filigran/design-system/dist/index.css` (`src/front.tsx`).

**Today.** At 1.2.0, `dist/tokens/theme.css`, `llms-full.txt` and the generated
token data (`fds-tokens.generated.ts`) define `--yellow-500` (`#eaa510`),
`--black-800` (`#000000e5`) and `--black-900` (`#000000f2`), but
`dist/index.css` does not. It holds `--yellow-{200,300,400,600,800}` and
`--black-{100,200,300,400,1000}` only. The header of `dist/index.css` says
Tailwind v4, which emits only the theme variables the library itself uses, so
any primitive no library component uses is dropped from the build. A `var()`
on a dropped token is invalid at computed-value time: a fill goes transparent
and a text colour falls back to the inherited one, with no error. Unit tests
and a `toHaveCSS` against a colour resolved in the same page cannot see it,
because both sides resolve to the same nothing.

**Workaround.** The matrix uses the nearest token that is compiled, with the
same intent, and a unit test (`investigations/matrix/matrixTokens.test.ts`)
fails when a `var(--…)` of the matrix code is not defined in
`dist/index.css`:

- Heat step 2: `--yellow-400` instead of `--yellow-500` (it keeps the
  luminance order between `--yellow-300` and `--orange-400`).
- Heat label ink: `--black-1000` instead of `--black-900`.
- Investigation badge background: `--gray-800` instead of `--black-800`
  (text `--gray-100`, 11.5:1).

**Ask.** Either compile every primitive of `theme.css` into `dist/index.css`
(Tailwind `@theme static`, or a plain `:root` block), or publish `theme.css`
as an entry point a product imports next to `index.css`, and state which file
is the token source in the README.

**Removal test.** At a pin where `dist/index.css` defines all three: switch
back to `--yellow-500`, `--black-900` and `--black-800` if the design asks for
them, run `matrixTokens.test.ts`, recompute the label contrast table of the
heatmap review (4.5:1 on every step, both themes), and check the cells, the
legend and the badge in a browser in both themes.

---

## 83. `Combobox` takes no `style`, so a form's field spacing is dropped

**Needed.** OpenCTI forms space their fields with an inline `style` handed to the
Formik field (`fieldSpacingContainerStyle`, `{ marginTop: 20 }`).
`AutocompleteFreeSoloField.jsx` renders the library `Combobox`, and the vocabulary
drawers pass such a style to it: `VocabularyCreation.tsx` (Aliases) and
`VocabularyEdition.tsx`.

**Today.** Measured on the installed build (`@filigran/design-system` 1.5.1,
`components/combobox/Combobox.mjs`): `ComboboxProps` has `className`, set on the
`data-combobox-root` div, but no `style`, and the remaining props go to the
combobox engine, not to the DOM. The style was dropped, so Aliases sat flush under
Description in the "Create a vocabulary" drawer.

**What the product did.** `className` is passed to `Combobox`. A `style` goes on a
plain `div` around it (`FDS-WORKAROUND #83`).

**Ask.** Accept `style` on `Combobox` and set it on the root, next to `className`.

**Removal test.** With `style` passed straight to `Combobox` and the wrapper
removed, the "Create a vocabulary" drawer keeps a 20px gap between Description and
Aliases.

---

## 84. No component pairs `SearchField` with a suggestions dropdown, so the top-bar pages list is a MUI `Popper`

**Where.** `SearchInput.jsx` (top bar variant) and
`search/NavSearchSuggestions.tsx`. Typing in the top-bar search lists the
platform pages matching the keyword, with a first `Search: <keyword>` row.
The list is keyboard-navigable (ArrowUp/ArrowDown), Enter on a page opens it,
and Enter with nothing highlighted starts the classic search.

**Gap.** `Combobox` owns its own input (`ComboboxInput`) and treats Enter as
"pick the highlighted option": there is always a value to commit, and no
"nothing highlighted, Enter submits the typed text" state. `SearchField`, the
field this bar uses (#20, #54), has no listbox or popup slot, no
`aria-activedescendant` wiring and no highlighted-row state. `HeaderSearch`
does not fit either (#54). So neither can host a free-text search with a
suggestions list.

**Workaround.** `SearchField` stays the input. A MUI `Popper` (not in the
enforced list) renders the rows from `List` and `ListItemButton`. The field
and rows are wired by hand: `role="combobox"`, `aria-expanded`,
`aria-controls`, `aria-activedescendant`, and `role="listbox"` / `"option"` on
the rows. The surface is a `Box` rather than `Paper`, which is enforced.
Marked `FDS-WORKAROUND #84`.

**Ask.** Either a `suggestions` slot on `SearchField` (and `HeaderSearch`)
that owns the popup, the ARIA wiring and the highlighted row, with Enter
submitting the typed text when no row is highlighted. Or a `Combobox` mode
where the input value is free text and Enter submits it unless an option is
highlighted.

**Removal test.** Replace the `Popper` by the library slot: typing must list
the pages, ArrowDown must highlight the first row (the screen reader announces
it), Enter on a page opens it, Enter with no highlight starts the classic
search, Escape closes the list without clearing the field, and a click on a
row must not blur the input first.

---

## 85. Pastel is the product default, against `Chip` RULE-07 — a recorded deviation, not a gap (resolved by 1.13.0)

**Status. Resolved (#20361).** `@filigran/design-system` 1.13.0 (#436, #439)
draws one chip style (tone fill and a 1px hairline in the tone ink) and makes
`.pastel` a no-op. OpenCTI pins 1.13.0 and removes the `pastel_colours`
preference, the Profile switch and the root class: no deviation is left.

**Where.** `useFdsThemeScope.ts` and the user preference `pastel_colours`
(#20305, #20306). An unset value resolves to `true`, so the document root
carries the `pastel` class and every severity chip draws the pastel fill.

**Library contract.** The `Chip` contract of `@filigran/design-system` 1.11.0,
RULE-07: never set pastel as a product default; the standard outlined colour
is the default and pastel is a user opt-in.

**Deviation.** OpenCTI keeps pastel on by default. Decision of Samuel
Hassine, 23 Nov 2026, to avoid a breaking change for existing users and
instances. XTM One and OpenCRQ follow the contract (standard by default).
Raised by the UX review of #20306 (advisory A2), not a finding.

**Ask.** The library either names this exception in RULE-07 (a product may
ship pastel as its default during a transition) or the OpenCTI default flips
to standard in a later release.

**Removal test.** At a release where an unset `pastel_colours` resolves to
`false`, or at a library pin whose RULE-07 allows the exception, close this
entry.

---

## 86. No hover card, so the XTM counterpart preview is a Tooltip laid out as a card

**Where.** `common/xtm/counterpart/core/XtmPivotPreview.tsx`, the preview the
XTM row marks open on hover and keyboard focus (#20153).

**Needed.** A small anchored card that opens on hover and on keyboard focus,
holds structured content (a mark, a title, a few facts, one line of action) and
stays readable by a screen reader, as a hover card.

**Today.** The library offers `Tooltip` (plain content, closes on leave) and
`Popover` (opens on click). Neither opens on hover with rich content.

**Consequence.** The preview is the content of the FDS `Tooltip`, laid out as
a card with `Box` and `Chip`. The same choice is made in OpenAEV and OpenCRQ.

**Ask.** A `HoverCard` (open on hover and focus, delay props, rich content,
the tooltip's positioning and portal).

**Removal test.** At a library pin that ships a hover card, the preview
renders inside it, opens on hover and on keyboard focus, and the row-mark tests
still pass.

---

## 87. `RichTextField`'s Ask AI cannot carry the product's gating, so OpenCTI lays its own button over the field

**Needed.** The Ask AI button of an HTML field (report, grouping and case
content, mappable content, the HTML file editor) is OpenCTI's `TextFieldAskAI`.
It renders in three states the library button does not have: without Enterprise
Edition it stays visible and its tooltip offers the upgrade (`EETooltip forAi`);
while the XTM One terms are pending it is disabled for non-administrators, with
"Ask Ariane isn't activated yet…" as its tooltip; and for an administrator a
click opens the terms dialog instead of the menu.

**Today.** Measured on the installed build (`@filigran/design-system` 1.5.1,
`components/rich-text-field/RichTextField.mjs`): the button renders only with
`aiActions` and `onAiAction`, is inert below `aiMinLength` with the
`askAiTooShort` label, and otherwise opens the action menu. There is no slot for
a product tooltip on the button, no disabled-with-reason state, and no way to
intercept the click before the menu opens.

**What the product did.** `FDS-WORKAROUND #87`. The field gets no `aiActions`;
`TextFieldAskAI` is positioned over the right end of the label row
(`components/fields/RichTextField.tsx`) or of the toolbar (no label:
`StixCoreObjectContent.tsx`), and `[role="status"]` / `[role="toolbar"]` get a
32px right padding so the unsaved-changes text and the toolbar tools stay clear
of it. Known limit, seen in the browser on 1.13.0 (2026-11-25): in fullscreen
the editing area moves into the library's dialog, away from the button laid
over the field, so Ask AI cannot be reached there.

**Ask.** Either a slot for the button's tooltip content plus a
disabled-with-reason state, or an `onAiOpen` callback that can cancel the menu,
so the product can gate the library button instead of drawing its own.

**Removal test.** On a report creation form without Enterprise Edition, the
library Ask AI button shows the upgrade tooltip; with XTM One terms pending, it
is disabled for a non-administrator with the explanation as its tooltip; and no
`TextFieldAskAI` is rendered by the two files above.

---

## 88. `RichTextField` does not expose its fullscreen state, so the mapping cannot tell where a selection was made

**Needed.** On a container's mapping view, selecting text in the read-only
content field (`readOnly` + `onTextSelection`) opens the drawer that maps the
selection to an entity. In fullscreen, that drawer opens underneath the
fullscreen dialog, out of sight. The product ignored selections made in
fullscreen before the migration.

**Today.** Measured on the installed build (`@filigran/design-system` 1.5.2,
`components/rich-text-field/RichTextField.mjs`): fullscreen is internal state
(`isFullscreen`) with no callback and no controlled prop, and `onTextSelection`
fires in fullscreen as well (the button is only off while `disabled`).

**What the product did.** `FDS-WORKAROUND #88`
(`components/fields/RichTextField.tsx`). The product forwards a selection only
when its anchor node lies inside the product's own container. In fullscreen
the library renders the editing area in its dialog, outside that container.

**Ask.** An `onFullscreenChange(open)` callback, or a controlled `fullscreen`
open state, so the host knows when the field is in fullscreen.

**Removal test.** On a report's mapping view, a selection made in fullscreen
does not open the mapping drawer, and the product no longer checks where the
selection's anchor lies.

---

## 89. `RichTextField` lets subscript and superscript stack on the same text

**Needed.** Subscript and superscript are exclusive: applying one to text that
carries the other replaces it, as the previous editor did.

**Today.** Measured in the browser on `@filigran/design-system` 1.13.0
(2026-11-25): Superscript on subscripted text writes `<sub><sup>…</sup></sub>`,
and both buttons show as pressed.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Make the two marks exclude each other (TipTap's `excludes` on the
`subscript` and `superscript` marks).

**Removal test.** Superscript on subscripted text gives `<sup>…</sup>` alone,
and the reverse gives `<sub>…</sub>` alone.

---

## 90. `RichTextField` to-do items put the checkbox on its own line

**Needed.** A to-do item reads as a checkbox followed by its text on one line.

**Today.** Measured in the browser on 1.13.0 (2026-11-25): the library styles
`ul[data-type=taskList]` (flex column, no bullets) but not its `li`, so each
item renders its `label` (the checkbox) above its `div` (the text).

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Lay out `ul[data-type=taskList] > li` as a row (`display: flex`,
aligned to the first line), with the text taking the remaining width.

**Removal test.** In a to-do list, each checkbox sits on the same line as the
start of its text.

---

## 91. `RichTextField` does not show an image's caption or link while editing

**Needed.** An image's caption and link, set in Image options, are visible in
the editing area, as they are once the content is displayed.

**Today.** Measured in the browser on 1.13.0 (2026-11-25): Image options saves
both (`<figure><a href><img></a><figcaption>…</figcaption></figure>` in the
HTML), but the editing view renders only the image, so the author sees no sign
that either was set until reopening Image options.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Render the caption under the image in the editing view, and mark a
linked image (an icon or the link's address).

**Removal test.** After setting a caption and a link in Image options, the
caption shows under the image and the image shows that it carries a link.

---

## 92. `RichTextField` highlight keeps the text colour, so light highlights are unreadable on a dark theme

**Needed.** Highlighted text stays readable whatever the theme.

**Today.** Measured in the browser on 1.13.0 (2026-11-25): Highlight writes
`<mark style="background-color: …; color: inherit">`, so in the dark theme the
light text is drawn on the light highlight (for example `#fff59d`) and can
barely be read.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Give highlighted text a colour that contrasts with the highlight (for
example dark text on light highlights), while keeping an explicit text colour
the author set.

**Removal test.** In the dark theme, text highlighted with a light colour
meets 4.5:1 contrast against the highlight.

---

## 93. Leaving `RichTextField` fullscreen scrolls the page back to the top

**Needed.** Leaving fullscreen returns the author to where they were on the
page.

**Today.** Measured in the browser on 1.13.0 (2026-11-25), on a report's
Content tab: the page's scroll container went from 311px to 0 after entering
and leaving fullscreen. The editing area moves into the fullscreen dialog, the
page loses its height meanwhile, and the scroll position is not restored.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Keep the field's height in the page while fullscreen is open, or
restore the scroll position on exit.

**Removal test.** Scroll a page down to the field, enter and leave fullscreen:
the page keeps its scroll position.

---

## 94. Switching list type with everything selected adds empty list items

**Needed.** Changing a list's type keeps its items as they are.

**Today.** Measured in the browser on 1.13.0 (2026-11-25): the editor keeps an
empty trailing paragraph after a list. With the whole content selected, each
switch (bullet, then numbered, then to-do) also wraps that paragraph, and a new
one is added after the list, so one empty item more appears at each switch.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Leave the trailing empty paragraph out of list commands, or drop the
empty item they create from it.

**Removal test.** Select all on a two-item list and switch its type three
times: the list still has two items.

---

## 95. `RichTextField` "Align left" writes an explicit `text-align: left`

**Needed.** Left is the default alignment, so choosing it removes the
alignment instead of storing one.

**Today.** Measured in the browser on 1.13.0 (2026-11-25): Align left writes
`style="text-align: left;"` on the paragraph, which then overrides an
inherited alignment (for example a right-to-left template) and adds noise to
the saved HTML.

**What the product did.** Nothing: no workaround, no marker.

**Ask.** Make Align left unset the alignment (`unsetTextAlign`) rather than set
it to `left`.

**Removal test.** Centre a paragraph, then choose Align left: the paragraph
has no `text-align` style left.

---

## 96. Entering `RichTextField` fullscreen opens the first toolbar tooltip at the top-left of the screen

**Needed.** Entering fullscreen puts the author back in the text, with no
tooltip left open.

**Today.** Measured on 1.13.0 (`components/rich-text-field/RichTextField.mjs`)
and unchanged in 1.14.0: the fullscreen `DialogContent` sets `onCloseAutoFocus`
but not `onOpenAutoFocus`, so the dialog focuses its first focusable element,
the first toolbar control ("Text style"). That control's tooltip opens on focus,
at the top-left of the full-screen dialog, and stays until focus moves. Reported
by review on #20144 (report Content tab, Editor view) and reproduced in a jsdom
test: after the Fullscreen click, the active element is the "Text style" button
and its tooltip is open.

**What the product did.** Nothing: no workaround, no marker. The product cannot
pass props to the library's dialog.

**Ask.** On open, prevent the default auto focus and focus the editor
(`onOpenAutoFocus`: `event.preventDefault()`, then `editor.commands.focus()`),
the way `onCloseAutoFocus` already returns focus on close.

**Removal test.** Click Fullscreen on a report's content field: the caret is in
the text and no tooltip is shown.

---

## 97. A field inside a `MenuSubContent` loses its arrow and letter keys to the menu

**Where.** `components/graph/components/GraphToolbarMoreActions.tsx`. A docked
toolbar sends the controls it has no room for to "More actions". A wide control
(the "Compare with my security posture" selector of the investigation matrix, at
laptop width) is listed there as an entry that opens a submenu holding the
control itself, as in the product mockup.

**Gap.** The submenu content handles every key pressed inside it: ArrowLeft
closes the submenu, Tab is prevented, and a letter starts the typeahead search.
A text field or a combobox inside it cannot move its caret with ArrowLeft, and
the submenu closes under the user. The library documents no way to host a field
in a menu.

**Workaround.** The submenu content wraps the control in an element that stops
the propagation of every key but Escape, so the field keeps its keys and
Escape still closes the menu. Tab and Shift+Tab move between the fields of the
control, wrapping around: the focus stays in the menu as in any menu (the
library prevents Tab; let through, it would leave the portalled menu and drop
the focus on the page), and no field traps it. Marked `FDS-WORKAROUND #97`. Pinned by
`ToolbarShell.test.tsx` (`lets a field inside a submenu take the keys typed in it`,
`keeps the focus in a submenu field on Tab, as in any menu`,
`moves Tab and Shift+Tab between the fields of a submenu, wrapping around`).

**Ask.** A supported way to put a form control in a `MenuSubContent` (or a
`MenuItem` variant holding one): the menu leaves the keys of a focused field to
it, and keeps Escape to close.

**Removal test.** Remove the wrapper: in the "More actions" submenu of the
matrix toolbar, typing a platform name and moving the caret with ArrowLeft
must work, Tab and Shift+Tab must move between the control's fields without
leaving the menu, and Escape must still close the menu.

## 98. `Header` is the only replacement for MUI `Toolbar`, but a toolbar that is not the page banner cannot use it

**Where.** `private/components/data/DataTableToolBar.tsx`, the selection
toolbar shown in the bottom drawer of the lists: the number of selected
elements and the bulk actions.

**Gap.** The regression policy maps `AppBar` and `Toolbar` to `Header`, which
renders a `<header>` exposing the `banner` landmark; its own documentation
forbids it for anything but the page banner (a page exposes one banner). MUI
`Toolbar` there is no banner: it is a plain flex row (a `div` with no role).
The library has no layout or toolbar container for such a row.

**Workaround.** The MUI `Toolbar` is replaced by a `div` carrying the same
inline style plus `position: relative`, which is all the MUI `Toolbar` added
once its inline style overrides its height and gutters: the rendering is
unchanged. Marked `FDS-WORKAROUND #98`.

**Ask.** Either the policy maps only `AppBar` to `Header`, `Toolbar` being
left to the product as layout, or the library ships a toolbar container
(`role="toolbar"` with its arrow key navigation) for action rows.

**Removal test.** With such a container, replace the `div`: the selection
toolbar keeps its height, its padding and the alignment of its count and
buttons, and `getByTestId('opencti-toolbar')` still finds it.

## 99. No Snackbar / Toast with an action button

**Needed.** An object created from a container's add panel (Report, Grouping,
Case) is now added to the container at once. The user is told so by a
transient message — "Observable created and added to the Report" — that
carries an **Undo** button and a **Close** button, stays at least 8 s, does not
hide while hovered or focused, and is announced as a status.

**Today.** The library ships no Snackbar, Toast or transient notification.
`--explain` does not list one, and the census classes `Snackbar` as
"no-lib-equivalent — feedback".

**Consequence.** OpenCTI keeps its global message,
`opencti-front/src/components/Message.tsx` (MUI `Snackbar` + `Alert`, fed by
`MESSAGING$`). A message may now carry an `action`; the Undo button is the
library `Button` (`@common/button/Button`), the close button the library
`IconButton`. The auto-hide pause on focus is done by hand.

**Ask.** A `Toast` / `Snackbar` component with: a severity, an optional action
button, a close button, an auto-hide duration paused while hovered or focused,
and `role="status"` (or `alert` for errors).

**Removal test.** Replace the MUI `Snackbar` + `Alert` in `Message.tsx` by the
library component: a success message with an action shows Undo and Close,
clicking Undo calls the action and closes the message, focusing Undo keeps the
message open, and `Message.test.tsx` passes unchanged.

## 100. `Snackbar` paints its close control grey, with no way to give it the product's blue

**Where.** `private/components/settings/config_preset/ConfigPresetResumeToast.tsx`. When the bootstrap
wizard is closed before the platform is set up, a toast offers to resume it ("Finish setting up your
platform", Resume set up). Its X is the only control that dismisses the wizard for good, and the design
asks for the blue X the product's dialogs have.

**Gap.** The close control of `Snackbar` is a tertiary `IconButton` whose `x` icon is forced to
`text-icon-default`. There is no prop or documented hook for its colour: `closable` only shows or hides it.

**Workaround.** The toast sets `closable={false}` and puts its own X in the `action` slot, next to Resume set
up: the same tertiary `IconButton` with the same `x` icon, left in the colour of the button (the brand
blue). The X dismisses the toast itself; a swipe still dismisses it through `onOpenChange`. Marked
`FDS-WORKAROUND #100`. Pinned by `ConfigPresetBootstrapWizard.test.tsx` (`stores the skip with the X of the
toast, and shows nothing more`).

**Ask.** A way to choose the tone of the close control of `Snackbar` (or a decision that the close of a
toast is always grey, which the design of this toast would then follow).

**Removal test.** Drop the X from the action slot and remove `closable={false}`: the X of the resume toast
must be blue, and the toast test above must pass with the library's own close control.

## 101. `Card` has no external link target, so a card that opens another site is a button

**Where.** `private/components/profile/NewsFeedBlogPostCard.tsx`, the cards of
the news feed Blogpost tab (#20474).

**Needed.** A card that opens an article of the Filigran blog in a new tab, as
a link to the user: Ctrl/Cmd-click, middle-click and "open in new tab" work,
and a screen reader announces a link, not a button.

**Today.** An interactive `Card` is a button: the title renders the stretched
`<button>` and the card takes an `onClick`. There is no `href` / `target` prop
and no `asChild` on `Card` or `CardTitle`.

**Workaround.** FDS-WORKAROUND #101 in `NewsFeedBlogPostCard.tsx`: `onClick`
calls `window.open(href, '_blank', 'noopener,noreferrer')`. The card is exposed
as one button named by its title. The link clicks (middle-click, "open in new
tab") stay unavailable.

**Ask.** An external link target on `Card` (`href` with `target` and `rel`, or
`asChild` on the title), rendering a real anchor under the stretched-link
pattern, with the card's hover and focus states.

**Removal test.** At a pin where `Card` can render an anchor: give the card the
link, delete the `onClick` and the marker, and confirm the card is a `link` role
named by its title, whose `href` is the Hub redirect.

## 102. `CardMedia` has no image fallback, and its children sit above the card's stretched button

**Where.** `private/components/profile/NewsFeedBlogPostCard.tsx`, the cover of
the news feed blogposts (#20474).

**Needed.** A cover that disappears when its image cannot be loaded (the url
comes from an external feed), and that opens the article when it is clicked,
like the rest of the card.

**Today.** `CardMedia` takes `src` / `alt`, which stays under the title's
stretched button but has no error state: a broken image leaves a broken icon.
The only way to hide it is to pass an `<img>` as a child, which `CardMedia`
wraps in a `relative z-10` element on purpose (a `<video>` keeps its own
controls). That puts the child above the stretched button: a click on the cover
does nothing and the card's hover state is lost there.

**Workaround.** FDS-WORKAROUND #102 in `NewsFeedBlogPostCard.tsx`: the `<img>`
is passed as a child, hidden on `onError`, and carries the card's click handler
and a pointer cursor. The keyboard already goes through the title button and the
image is not focusable. The card's hover highlight is still lost over the cover.

**Ask.** An error fallback on `CardMedia` `src` (a hidden media, or a
`fallback` slot / `onError` prop), so the image can stay under the stretched
link.

**Removal test.** At a pin where `CardMedia` hides or replaces a broken `src`:
pass `src` / `alt`, delete the `onClick` and the error state of the image and the
marker, and confirm the cover opens the article (the e2e test of the cover click)
and the hover highlight covers it.

## 103. `AvatarGroup` avatars are focusable and take the click, so a group inside an interactive card breaks it

**Where.** `private/components/profile/NewsFeedBlogPostCard.tsx`, the authors
of the footer (#20474).

**Needed.** Avatars that only illustrate names already written next to them,
inside a card that is itself the only control.

**Today.** Each avatar of `AvatarGroup` has `tabIndex={0}`, for its tooltip.
Inside an interactive `CardFooter`, a `[tabindex]` element gets
`pointer-events-auto`. A click on an avatar does not open the card's link, and
every card adds one tab stop per author (plus the overflow one past four).

**Consequence.** No workaround: this is a known limitation of the card, marked
by a comment in `NewsFeedBlogPostCard.tsx`. The "single control" unit test counts
`role=button` only and does not see the tab stops.

**Ask.** A non-interactive `AvatarGroup` (no tooltip, no tab stop, no pointer
events), for the groups whose names are written next to them.

**Removal test.** At a pin with a non-interactive `AvatarGroup`: use it in the
card footer, delete the comment, and confirm a click on an avatar opens the
article and the card has a single tab stop.

## 104. `Button` has no prop to translate its `loading` status text

**Where.** `private/components/common/form/StixCoreObjectFileExportForm.tsx`, the
Create button of the export dialog (#10645).

**Needed.** A localized dialog whose submit button shows a spinner while it runs.

**Today.** With `loading`, the library renders a screen-reader-only
`role="status"` text "Loading…" hardcoded in English. `Button` has no prop to
translate it.

**Consequence.** French or Japanese screen-reader users hear English inside a
localized dialog. The button sets `aria-label` to keep that text out of its
accessible name, which does not translate the status text itself.

**Ask.** A prop (for example `loadingLabel`) for the status text of `loading`.

**Removal test.** At a pin with that prop: pass `t_i18n('Loading')` on the Create
button and confirm the status text is localized.

## 105. `ColorPicker` gives no way to know when its panel closes

**Where.** `private/components/settings/sub_types/scale_configuration/ScaleConfigurationLine.tsx`,
the colour of each limit and marker row of the scale configuration (#20961).

**Needed.** A field that commits its colour once the user is done picking it, as the
former MUI field did when its popover closed.

**Today.** `ColorPicker` holds the open state of its panel itself and exposes neither
`open` nor `onOpenChange`. `onValueChange` fires on every drag frame and every
keystroke of the hex field. The rest props reach the hex input only, whose `onBlur`
fires as soon as focus moves into the panel, before a colour is picked.

**Consequence.** The row keeps the colour locally and sends it up to the scale
300 ms after the last change, or when the hex field loses focus: a timer stands in
for "the panel closed".

**Ask.** `open` / `onOpenChange` (as the Radix popover underneath has), or an
`onValueCommit` fired when the panel closes.

**Removal test.** At a pin with that prop: commit the colour from it, delete
`COLOR_COMMIT_DELAY_MS` and its timer, and check that dragging in the panel sends
one update when the panel closes.

## 106. A `Tooltip` opens when focus comes back to its trigger after a mouse click

**Where.** `components/common/tooltip/TooltipTrigger.tsx`, which every `TooltipTrigger` in the
product imports instead of the library's, `IconButton`'s `tooltip` included (#18929).

**Needed.** A tooltip that opens on hover and on keyboard focus, and stays closed when
a dialog, drawer or menu opened from its trigger closes and hands focus back to it.

**Today.** `TooltipTrigger` opens on every focus that no pointerdown preceded. A `Dialog`,
`Drawer` or `Menu` returns focus to its trigger when it closes, so after a mouse click the
tooltip opens and stays until the trigger loses focus: the top bar import button, the bulk
actions of the data tables, the graph toolbar menu. MUI's own `Tooltip` opens on focus only
when the element matches `:focus-visible`.

**Consequence.** The project `TooltipTrigger` wraps the library's and calls `preventDefault()`
on a focus whose target is focused without matching `:focus-visible`, which skips the library's
open-on-focus.

**Ask.** Open on focus only when the focused element matches `:focus-visible`, or a prop to ask for it.
The report, with a tested change, is the `Tooltip` entry of `FDS-GAPS.md`.

**Removal test.** At a pin with that behaviour, from the library or from Radix
(radix-ui/primitives#4208): re-export the library's `TooltipTrigger` from the project file, click
the import button, cancel the dialog, and check that the tooltip stays closed while Tab still
opens it.
