<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.

## What Lovable manages

Rules outside this block are the project's own. Change the pieces below in
Lovable, not by hand. With the [Lovable MCP](https://mcp.lovable.dev)
connected, `send_message` asks Lovable to do it; otherwise ask the user to
use the editor.

- **Database.** Do not add or edit `supabase/migrations/` or `drizzle/`.
  Ask Lovable to change the schema.
- **Generated files.** Do not edit a file whose header says it is automatically
  generated.
- **AI gateway.** Keep model calls on Lovable's gateway, and keep
  `LOVABLE_API_KEY` out of browser code.
- **Connectors.** Lovable provides native connectors. `list_connectors` shows
  which are enabled; `add_connector` only returns the dashboard link. When a
  connector is enabled, calls go through the connector gateway and need
  `LOVABLE_API_KEY`. When Lovable does not provide one, users can bring their
  own key and store it in Secrets.
- **Secrets.** Lovable manages them. Do not put secret values in the repo.
<!-- LOVABLE:END -->

## Tool execution
- Run local file hashing and byte analysis in a dedicated browser worker so large files cannot block the interface.
- Use a stable empty server snapshot for browser event stores so live events cannot cause hydration mismatches.
- Keep unavailable active network inspection explicit; URL schemes, empty redirect chains, and missing measurements are not verified security results.
- Threat-intel providers (VirusTotal, Google Safe Browsing, URLhaus) are called only from src/lib/reputation.server.ts via server functions; keys stay server-side and provider errors are logged by status only, never URLs, because Safe Browsing takes its key as a query parameter.
- Provider results are cached in memory per server instance and every lookup passes the shared network quota, to limit spend and abuse.
- A provider counts as connected only after a live test request succeeds; configuration alone is not verification.

- Website inspection RPCs require verified authentication and owner-scoped history reads before provider fetches; UUID knowledge alone must never grant access to private scans.
- Private visibility is the default; server validation requires explicit submission consent and blocks non-private submissions for query strings, fragments and confidential paths.
- Store website results in owner-only cloud history and reuse completed results; use atomic per-scan polling pacing, with bounded screenshot caching, to reduce provider calls.
- Keep private inspection/history panels hidden for visitors without a session rather than displaying login prompts or weakening access control.
- Parse observed website results through client-safe schemas; absent verdicts, headers, redirect observations and counts remain unknown rather than fabricated successes.
- Private history uses 15-second refreshes because realtime broadcast tables are unavailable; browser event logs record actual scan transitions without confidential URL parameters.
