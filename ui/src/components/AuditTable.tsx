import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, ChevronLeft, ChevronRight, Film, RefreshCw, Search, Tv, X } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, fmtRelativeTs, fmtTs } from "@/api";
import { AuditEventDialog, actionLabel, eventIds, formatSeasons } from "@/components/AuditEventDialog";

const METHODS = ["", "GET", "POST", "PUT", "DELETE"];
const CALLERS = ["", "radarr", "sonarr", "tautulli", "admin", "unknown"];

export interface KindOption { value: string; label: string }

const PAGE_SIZE_KEY = "relayarr_activity_page_size";
const PAGE_SIZE_OPTIONS = [25, 50, 100, 250] as const;
const TIME_RANGES = [
  { value: "all", label: "All time", secs: 0 },
  { value: "24h", label: "Last 24h", secs: 86400 },
  { value: "7d", label: "Last 7 days", secs: 7 * 86400 },
  { value: "30d", label: "Last 30 days", secs: 30 * 86400 },
] as const;

function readSavedPageSize(): number {
  try {
    const raw = Number(localStorage.getItem(PAGE_SIZE_KEY));
    if ((PAGE_SIZE_OPTIONS as readonly number[]).includes(raw)) return raw;
  } catch {
    /* ignore */
  }
  return 50;
}

function buildPageNumbers(current: number, totalPages: number): (number | "ellipsis")[] {
  if (totalPages <= 7) return Array.from({ length: totalPages }, (_, i) => i + 1);
  const pages: (number | "ellipsis")[] = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(totalPages - 1, current + 1);
  if (start > 2) pages.push("ellipsis");
  for (let p = start; p <= end; p++) pages.push(p);
  if (end < totalPages - 1) pages.push("ellipsis");
  pages.push(totalPages);
  return pages;
}

/** Filterable audit table with page-size selector, numbered pagination, detail popup, and responsive mobile cards. */
export function AuditTable({ presetKind, kindOptions, showCallerFilter = true, presetCaller, activity = false, onTestTitle, onOpenService }: {
  presetKind: string;
  kindOptions: KindOption[];
  showCallerFilter?: boolean;
  presetCaller?: string;
  /** Simplified requester view (Activity page): time / who / what / decision / status. */
  activity?: boolean;
  onTestTitle?: (service: "radarr" | "sonarr", id: number) => void;
  onOpenService?: (service: string) => void;
}) {
  const [pageSize, setPageSize] = useState<number>(readSavedPageSize);
  const initialCache = api.peek.audit(presetKind || undefined, pageSize, { caller: presetCaller });
  const [counts, setCounts] = useState<Record<string, number>>(() => initialCache?.counts || {});
  const [events, setEvents] = useState<any[]>(() => initialCache?.events || []);
  const [total, setTotal] = useState<number>(() => (typeof initialCache?.total === "number" ? initialCache.total : (initialCache?.events?.length || 0)));
  const [page, setPage] = useState(1);
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const [loadingPage, setLoadingPage] = useState(false);
  const [initialLoading, setInitialLoading] = useState(() => !initialCache);
  const [kind, setKind] = useState(presetKind);
  const [outcome, setOutcome] = useState("all");
  const [method, setMethod] = useState("all");
  const [caller, setCaller] = useState("all");
  const [range, setRange] = useState("all");
  const [q, setQ] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const didMount = useRef(false);
  const topRef = useRef<HTMLDivElement | null>(null);

  const effectiveKind = activity
    ? outcome === "upgraded"
      ? "success"
      : outcome === "all"
        ? presetKind
        : outcome
    : kind;
  const effectiveUpgraded = activity && outcome === "upgraded" ? true : undefined;
  const rangeDef = TIME_RANGES.find((r) => r.value === range);

  async function fetchPage(targetPage: number, size: number) {
    if (!initialLoading) setLoadingPage(true);
    try {
      const since = rangeDef && rangeDef.secs > 0 ? Math.floor(Date.now() / 1000) - rangeDef.secs : undefined;
      const offset = (Math.max(1, targetPage) - 1) * size;
      const r = await api.audit(
        effectiveKind ? effectiveKind : undefined,
        size,
        {
          method: method === "all" ? undefined : method,
          caller: activity ? (caller !== "all" ? caller : presetCaller) : showCallerFilter && caller !== "all" ? caller : presetCaller,
          q: q.trim() || undefined,
          since,
          upgraded: effectiveUpgraded,
          offset,
        },
      );
      const batch = r.events || [];
      setEvents(batch);
      setTotal(typeof r.total === "number" ? r.total : offset + batch.length);
      setCounts(r.counts || {});
    } catch (e) {
      toast.error(String(e));
    } finally {
      setInitialLoading(false);
      setLoadingPage(false);
    }
  }

  async function load() {
    await fetchPage(page, pageSize);
  }

  function changePage(next: number) {
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const clamped = Math.min(Math.max(1, next), totalPages);
    if (clamped === page) return;
    setPage(clamped);
    topRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function changePageSize(nextSize: number) {
    setPageSize(nextSize);
    setPage(1);
    try {
      localStorage.setItem(PAGE_SIZE_KEY, String(nextSize));
    } catch {
      /* ignore */
    }
  }

  function resetFilters() {
    setKind(presetKind);
    setOutcome("all");
    setMethod("all");
    setCaller("all");
    setRange("all");
    setQ("");
    setPage(1);
  }

  // Reset to page 1 when filters change (skipping initial mount).
  useEffect(() => {
    if (!didMount.current) return;
    setPage(1);
  }, [effectiveKind, effectiveUpgraded, method, caller, range, q]);

  useEffect(() => {
    if (!didMount.current) {
      didMount.current = true;
      void fetchPage(1, pageSize);
      return;
    }
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => void fetchPage(page, pageSize), q.trim() ? 250 : 0);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [effectiveKind, effectiveUpgraded, method, caller, range, q, page, pageSize]);

  const filtered = (activity ? outcome !== "all" : kind !== presetKind)
    || method !== "all"
    || caller !== "all"
    || range !== "all"
    || q.trim() !== "";
  const visibleEvents = events;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const startIdx = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const endIdx = Math.min(total, (page - 1) * pageSize + events.length);

  const activeChips: { label: string; clear: () => void }[] = [];
  if (activity && outcome !== "all") {
    const map: Record<string, string> = {
      success: "Allowed",
      upgraded: "Upgraded",
      denied: "Blocked (policy)",
      "auth-failed": "Rejected (bad key)",
    };
    activeChips.push({ label: `Status: ${map[outcome] || outcome}`, clear: () => setOutcome("all") });
  } else if (!activity && kind !== presetKind) {
    const match = kindOptions.find((o) => o.value === kind);
    activeChips.push({ label: `Kind: ${match?.label || kind}`, clear: () => setKind(presetKind) });
  }
  if (caller !== "all") {
    const map: Record<string, string> = { radarr: "Movies", sonarr: "Series", tautulli: "Tautulli", admin: "Admin", unknown: "Unknown" };
    activeChips.push({ label: `${activity ? "Type" : "Caller"}: ${map[caller] || caller}`, clear: () => setCaller("all") });
  }
  if (!activity && method !== "all") {
    activeChips.push({ label: `Method: ${method}`, clear: () => setMethod("all") });
  }
  if (range !== "all" && rangeDef) {
    activeChips.push({ label: rangeDef.label, clear: () => setRange("all") });
  }
  if (q.trim() !== "") {
    activeChips.push({ label: `Search: "${q.trim()}"`, clear: () => setQ("") });
  }

  return (
    <div ref={topRef} className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {activity ? (
          <>
            <Select value={caller} onValueChange={setCaller}>
              <SelectTrigger className="w-36" aria-label="Filter by type"><SelectValue placeholder="Type" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All types</SelectItem>
                <SelectItem value="radarr">Movies</SelectItem>
                <SelectItem value="sonarr">Series</SelectItem>
                <SelectItem value="tautulli">Tautulli</SelectItem>
                <SelectItem value="unknown">Unknown</SelectItem>
              </SelectContent>
            </Select>
            <Select value={outcome} onValueChange={setOutcome}>
              <SelectTrigger className="w-44" aria-label="Filter by status"><SelectValue placeholder="Status" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                <SelectItem value="success">Allowed</SelectItem>
                <SelectItem value="upgraded">Upgraded</SelectItem>
                <SelectItem value="denied">Blocked (policy)</SelectItem>
                <SelectItem value="auth-failed">Rejected (bad key)</SelectItem>
              </SelectContent>
            </Select>
          </>
        ) : (
          <Select value={kind} onValueChange={setKind}>
            <SelectTrigger className="w-52" aria-label="Filter by kind"><SelectValue placeholder="Kind" /></SelectTrigger>
            <SelectContent>
              {kindOptions.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
        <Select value={range} onValueChange={setRange}>
          <SelectTrigger className="w-36" aria-label="Filter by time range"><SelectValue placeholder="Time range" /></SelectTrigger>
          <SelectContent>
            {TIME_RANGES.map((r) => <SelectItem key={r.value} value={r.value}>{r.label}</SelectItem>)}
          </SelectContent>
        </Select>
        {!activity && (
          <Select value={method} onValueChange={setMethod}>
            <SelectTrigger className="w-36" aria-label="Filter by method"><SelectValue placeholder="Method" /></SelectTrigger>
            <SelectContent>{METHODS.map((m) => <SelectItem key={m} value={m || "all"}>{m || "any method"}</SelectItem>)}</SelectContent>
          </Select>
        )}
        {!activity && showCallerFilter && (
          <Select value={caller} onValueChange={setCaller}>
            <SelectTrigger className="w-44" aria-label="Filter by caller"><SelectValue placeholder="Caller" /></SelectTrigger>
            <SelectContent>{CALLERS.map((c) => <SelectItem key={c} value={c || "all"}>{c || "any caller"}</SelectItem>)}</SelectContent>
          </Select>
        )}
        <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            className="pl-8 pr-8"
            placeholder={activity ? "Search title, rule, route…" : "Search route, reason, caller…"}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          {q && (
            <button
              type="button"
              onClick={() => setQ("")}
              className="absolute right-2 top-2 rounded p-0.5 text-muted-foreground hover:text-foreground"
              aria-label="Clear search"
            >
              <X className="size-4" />
            </button>
          )}
        </div>
        <div className="flex items-center gap-2 sm:ml-auto">
          <span className="text-xs text-muted-foreground whitespace-nowrap">Show</span>
          <Select value={String(pageSize)} onValueChange={(v) => changePageSize(Number(v))}>
            <SelectTrigger className="w-[76px]" aria-label="Rows per page"><SelectValue /></SelectTrigger>
            <SelectContent>
              {PAGE_SIZE_OPTIONS.map((n) => (
                <SelectItem key={n} value={String(n)}>{n}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" onClick={load} disabled={loadingPage}>
            <RefreshCw className={`size-4 ${loadingPage ? "animate-spin" : ""}`} /> Refresh
          </Button>
        </div>
      </div>
      {activeChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {activeChips.map((chip) => (
            <Badge key={chip.label} variant="secondary" className="gap-1 pr-1 font-normal">
              <span>{chip.label}</span>
              <button
                type="button"
                onClick={chip.clear}
                className="rounded-sm p-0.5 hover:bg-muted-foreground/20"
                aria-label={`Remove filter ${chip.label}`}
              >
                <X className="size-3" />
              </button>
            </Badge>
          ))}
          <Button variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={resetFilters}>
            Reset filters
          </Button>
        </div>
      )}
      {!activity && (
        <p className="text-xs text-muted-foreground">
          Counts: {Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(" · ") || "none yet"}
        </p>
      )}
      {initialLoading ? (
        <div className="divide-y rounded-lg border" aria-busy="true" aria-label={activity ? "Loading activity" : "Loading audit log"}>
          <div className="p-3"><Skeleton className="h-12 w-full rounded-lg" /></div>
          <div className="p-3"><Skeleton className="h-12 w-full rounded-lg" /></div>
          <div className="p-3"><Skeleton className="h-12 w-full rounded-lg" /></div>
          <div className="p-3"><Skeleton className="h-12 w-full rounded-lg" /></div>
        </div>
      ) : (activity ? visibleEvents.length === 0 : events.length === 0) ? (
        <p className="text-sm text-muted-foreground">
          {filtered ? "No events match these filters." : "No events recorded yet."}
        </p>
      ) : activity ? (
        <>
        {/* Mobile stacked cards */}
        <div className="flex flex-col gap-2 md:hidden">
          {visibleEvents.map((e: any, i: number) => {
            const ok = e.kind === "success" && e.status >= 200 && e.status < 300;
            const blocked = e.kind === "denied" || e.kind === "auth-failed";
            const profileName = e.profile_applied || e.profile_submitted;
            return (
              <div
                key={i}
                className="flex cursor-pointer items-start gap-3 rounded-lg border p-3 transition-colors hover:bg-muted/50"
                onClick={(ev) => {
                  if ((ev.target as HTMLElement).closest("a,button,input,select,[role=switch]")) return;
                  setSelectedEvent(e);
                }}
              >
                {e.poster_url ? (
                  <img src={e.poster_url} alt="" className="h-16 w-11 shrink-0 rounded object-cover" loading="lazy" />
                ) : (
                  <span className="flex h-16 w-11 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                    {e.caller === "sonarr" ? <Tv className="size-4" /> : <Film className="size-4" />}
                  </span>
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-medium leading-snug">
                      {e.title || (blocked ? actionLabel(e) : e.reason)}
                    </span>
                    {!ok && (
                      <Badge variant="destructive" className="shrink-0">
                        {e.status}
                      </Badge>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {blocked && e.title ? `${actionLabel(e)} · ` : ""}
                    {e.requested_by ? `${e.requested_by} · ` : ""}{fmtRelativeTs(e.ts)}
                  </p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {e.upgraded ? (
                      <Badge variant="outline" className="gap-1 border-emerald-500/35 bg-emerald-500/15 text-xs text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                        <ArrowUpRight className="size-3" />{profileName || "Upgraded"}{e.rule_name ? ` · ${e.rule_name}` : ""}
                      </Badge>
                    ) : ok ? (
                      <Badge variant="outline" className="border-sky-500/35 bg-sky-500/15 text-xs text-sky-700 dark:bg-sky-500/20 dark:text-sky-300">
                        {profileName || "Default"}{e.rule_name ? ` · ${e.rule_name}` : ""}
                      </Badge>
                    ) : blocked ? (
                      <Badge variant="outline" className="border-destructive/40 text-xs text-destructive">{actionLabel(e)}</Badge>
                    ) : null}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
        {/* Desktop table */}
        <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Time</TableHead>
              <TableHead>Requested by</TableHead>
              <TableHead>Title</TableHead>
              <TableHead>Profile</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visibleEvents.map((e: any, i: number) => {
              const { tmdbId } = eventIds(e);
              const tmdbUrl = tmdbId ? `https://www.themoviedb.org/${e.caller === "sonarr" ? "tv" : "movie"}/${tmdbId}` : null;
              const typeLabel = e.caller === "radarr" ? "Movie" : e.caller === "sonarr" ? "Series" : null;
              const ok = e.kind === "success" && e.status >= 200 && e.status < 300;
              const blocked = e.kind === "denied" || e.kind === "auth-failed";
              const profileName = e.profile_applied || e.profile_submitted;
              return (
                <TableRow
                  key={i}
                  className="cursor-pointer"
                  title="Click for full event details"
                  onClick={(ev) => {
                    if ((ev.target as HTMLElement).closest("a,button,input,select,[role=switch]")) return;
                    setSelectedEvent(e);
                  }}
                >
                  <TableCell className="whitespace-nowrap text-muted-foreground" title={fmtTs(e.ts)}>
                    {fmtRelativeTs(e.ts)}
                  </TableCell>
                  <TableCell>
                    {e.requested_by ? (
                      e.seerr_user_url ? (
                        <a href={e.seerr_user_url} target="_blank" rel="noreferrer" className="hover:underline" title="View Seerr profile">{e.requested_by}</a>
                      ) : e.requested_by
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <span className="flex items-center gap-2.5">
                      {e.poster_url ? (
                        <img src={e.poster_url} alt="" className="h-14 w-9 shrink-0 rounded object-cover" loading="lazy" />
                      ) : (
                        <span className="flex h-14 w-9 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                          {e.caller === "sonarr" ? <Tv className="size-4" /> : <Film className="size-4" />}
                        </span>
                      )}
                      <span className="flex min-w-0 flex-col">
                        <span className="flex flex-wrap items-center gap-1.5">
                          {tmdbUrl ? (
                            <a href={tmdbUrl} target="_blank" rel="noreferrer" className="font-medium hover:underline" title="Open on TMDB">
                              {e.title || (blocked ? actionLabel(e) : e.reason)}
                            </a>
                          ) : (
                            <span className={e.title ? "font-medium" : "text-muted-foreground"}>{e.title || (blocked ? actionLabel(e) : e.reason)}</span>
                          )}
                          {e.title && e.year ? <span className="text-xs text-muted-foreground">({e.year})</span> : null}
                          {typeLabel && <span className="text-xs text-muted-foreground">· {typeLabel}</span>}
                        </span>
                        {blocked && e.title && (
                          <span className="text-xs text-destructive">{actionLabel(e)} blocked</span>
                        )}
                        {e.caller === "sonarr" && Array.isArray(e.seasons) && e.seasons.length > 0 && (
                          <span className="text-xs text-muted-foreground">{formatSeasons(e.seasons)} requested</span>
                        )}
                      </span>
                    </span>
                  </TableCell>
                  <TableCell>
                    {e.upgraded ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge variant="outline" className="w-fit gap-1 border-emerald-500/35 bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                          <ArrowUpRight className="size-3" />
                          {profileName || "Upgraded"}
                        </Badge>
                        {e.rule_name && <span className="text-xs text-muted-foreground">via {e.rule_name}</span>}
                      </div>
                    ) : ok ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge variant="outline" className="w-fit border-sky-500/35 bg-sky-500/15 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300">
                          {profileName || "Default"}
                        </Badge>
                        {e.rule_name && <span className="text-xs text-muted-foreground">via {e.rule_name}</span>}
                      </div>
                    ) : blocked ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge variant="destructive" className="w-fit">
                          {e.kind === "auth-failed" ? `Auth failed · ${e.status}` : `Blocked · ${e.status}`}
                        </Badge>
                        <span className="text-xs text-muted-foreground">{actionLabel(e)}</span>
                      </div>
                    ) : (
                      <Badge variant="destructive" className="w-fit">{e.status}</Badge>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        </div>
        </>
      ) : (
        <Table>
          <TableHeader><TableRow><TableHead>Time</TableHead><TableHead>Kind</TableHead><TableHead>Route</TableHead><TableHead>Method</TableHead><TableHead>Caller</TableHead><TableHead>Key fp</TableHead><TableHead>Status</TableHead><TableHead>Detail</TableHead></TableRow></TableHeader>
          <TableBody>
            {events.map((e: any, i: number) => (
              <TableRow key={i} className="cursor-pointer" onClick={() => setSelectedEvent(e)}>
                <TableCell className="whitespace-nowrap">{fmtTs(e.ts)}</TableCell>
                <TableCell>
                  <Badge variant={e.kind === "denied" || e.kind === "auth-failed" ? "destructive" : "secondary"}
                    className={e.kind === "success" ? "bg-success text-success-foreground hover:bg-success/90" : undefined}>
                    {e.kind}
                  </Badge>
                </TableCell>
                <TableCell className="font-mono text-xs">{e.route}</TableCell>
                <TableCell>{e.method}</TableCell>
                <TableCell>{e.caller}</TableCell>
                <TableCell className="font-mono text-xs">{e.key_fp || "—"}</TableCell>
                <TableCell>{e.status}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  <span className="flex items-center gap-2">
                    {e.poster_url && <img src={e.poster_url} alt="" className="h-8 w-5 shrink-0 rounded object-cover" loading="lazy" />}
                    <span className="truncate">{e.title ? `${e.title} — ${e.reason}` : e.reason}</span>
                  </span>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {!initialLoading && total > 0 && (
        <div className="flex flex-col items-center justify-between gap-3 pt-1 sm:flex-row">
          <p className="text-xs text-muted-foreground">
            Showing <span className="font-medium text-foreground">{startIdx}–{endIdx}</span> of{" "}
            <span className="font-medium text-foreground">{total}</span>
          </p>
          {totalPages > 1 && (
            <div className="flex items-center gap-1" role="navigation" aria-label="Pagination">
              <Button
                variant="outline"
                size="sm"
                onClick={() => changePage(page - 1)}
                disabled={page <= 1 || loadingPage}
                aria-label="Previous page"
              >
                <ChevronLeft className="size-4" />
                <span className="hidden sm:inline">Prev</span>
              </Button>
              {buildPageNumbers(page, totalPages).map((item, idx) =>
                item === "ellipsis" ? (
                  <span key={`e-${idx}`} className="px-1.5 text-xs text-muted-foreground">…</span>
                ) : (
                  <Button
                    key={item}
                    variant={item === page ? "default" : "outline"}
                    size="sm"
                    className="h-8 min-w-8 px-2"
                    onClick={() => changePage(item)}
                    disabled={loadingPage}
                    aria-current={item === page ? "page" : undefined}
                  >
                    {item}
                  </Button>
                ),
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => changePage(page + 1)}
                disabled={page >= totalPages || loadingPage}
                aria-label="Next page"
              >
                <span className="hidden sm:inline">Next</span>
                <ChevronRight className="size-4" />
              </Button>
            </div>
          )}
        </div>
      )}
      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onTestTitle={onTestTitle}
        onOpenService={onOpenService}
      />
    </div>
  );
}

export const REQUEST_KINDS: KindOption[] = [
  { value: "success,denied,auth-failed", label: "All request activity" },
  { value: "success", label: "Successful requests" },
  { value: "denied", label: "Blocked (policy)" },
  { value: "auth-failed", label: "Rejected (bad key)" },
];

export const ADMIN_KINDS: KindOption[] = [
  { value: "admin-denied,admin-login,admin-rules,admin-settings,admin-restart", label: "All admin activity" },
  { value: "admin-login", label: "Sign-ins" },
  { value: "admin-rules", label: "Rule changes" },
  { value: "admin-settings", label: "Settings changes" },
  { value: "admin-restart", label: "Restarts" },
  { value: "admin-denied", label: "Admin access denied" },
];
