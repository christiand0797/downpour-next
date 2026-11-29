# List row names for screen readers

Every table in Downpour Next is built from a `DataTemplate`, so the `ListViewItem` that wraps a row
starts with no automation name. A screen reader then announces only "list item", which makes an
inventory page unusable by itself. The fix names the container after the text the row actually shows.

## What is named

`MainWindow.NavFrame_Navigated` calls `Downpour_Desktop.RowNaming.AttachToPage(page)` for the page
that was just navigated to. When the page is loaded, the behavior walks its visual tree, hooks every
`ListViewBase`, and subscribes to `ContainerContentChanging`. Each realized container gets a name
composed from its own visible `TextBlock`s in visual-tree order.

A page that names its own rows keeps that wording: the behavior does not overwrite an existing name,
and only clears names it wrote itself. The scheduled-task rows rely on this to announce their state
and folder.

- Icon glyphs (`Segoe MDL2 Assets`, `Segoe Fluent Icons`) are skipped, so a row does not announce a
  private-use code point.
- Collapsed text blocks are skipped.
- The walk is bounded to six levels and 24 text pieces per row.
- Recycling clears the name, and re-realizing or replacing the row's data recomputes it, so a reused
  container never keeps the previous row's name.

`Downpour.Core.RowName.Compose` holds the text rules and is unit-tested independent of XAML:

- whitespace is collapsed, empty pieces are dropped;
- dash/bullet placeholders (`—`, `–`, `-`, `·`, `…`, and similar punctuation) are dropped, because they
  say "no value" and add nothing when spoken;
- repeated pieces are dropped (a row that shows the same host twice reads once);
- at most eight pieces, joined with `", "`;
- at most 240 characters, shortened with `…` and never split through a surrogate pair.

Examples: `svchost.exe, 1204, Running, Automatic`; `TCP, 10.0.0.5:443, 52.1.1.9:443, Established`.

## What this does not cover

- `ItemsRepeater` and non-list controls (cards, chart hosts) are not hooked; they are not row tables.
- A list that is realized after the page has loaded — inside an unopened tab, flyout or expander — is
  not reached by the one walk at load. The tables on a page's initial surface are covered.
- A row whose bound text changes without a new data context keeps its previous name until it is
  re-realized. List paging, refresh and one-second live updates all replace or re-realize rows, so
  this is limited to late property notifications on an unchanged row object.
- The behavior has not been observed with Narrator or a UI Automation client on a running build. The
  composition rules are unit-tested; the XAML wiring is compile-checked only.
