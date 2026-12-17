import {
  ArrowUpRight,
  ExternalLink,
  Film,
  FlaskConical,
  Settings2,
  ShieldAlert,
  Tv,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { fmtRelativeTs, fmtTs } from "@/api";

export const CALLER_LABELS: Record<string, string> = {
  radarr: "Radarr",
  sonarr: "Sonarr",
  tautulli: "Tautulli",
  admin: "Admin",
  unknown: "Unknown caller",
};

export const SERVICE_ICONS: Record<string, string> = {
  radarr: "/admin/ui/icons/radarr.ico",
  sonarr: "/admin/ui/icons/sonarr.ico",
  tautulli: "/admin/ui/icons/tautulli.ico",
};

export function formatSeasons(seasons: number[]): string {
  const nums = [...new Set(seasons)].sort((a, b) => a - b);
  const parts: string[] = [];
  let start = nums[0], prev = nums[0];
  for (const n of [...nums.slice(1), NaN]) {
    if (n === prev + 1) { prev = n; continue; }
    parts.push(start === prev ? `${start}` : `${start}–${prev}`);
    start = prev = n;
  }
  return `Season${nums.length === 1 ? "" : "s"} ${parts.join(", ")}`;
}

const TAUTULLI_CMDS: Record<string, string> = {
  get_tautulli_info: "Tautulli info",
  get_item_watch_time_stats: "Item watch stats",
  get_item_user_stats: "Item user stats",
  get_user_watch_time_stats: "User watch stats",
  get_history: "Watch history",
};

function eventContext(e: any): Record<string, string> {
  const ctx = e?.context;
  if (!ctx || typeof ctx !== "object") return {};
  const out: Record<string, string> = {};
  for (const key of ["path", "service", "client", "forwarded", "host", "ua", "key", "key_src", "cmd"]) {
    if (typeof ctx[key] === "string" && ctx[key]) out[key] = ctx[key];
  }
  return out;
}

function requestLine(e: any, ctx: Record<string, string>): string {
  return `${e.method || "GET"} ${ctx.path || e.route || ""}`.trim();
}

function authCopy(e: any): { title: string; detail: string } {
  const ctx = eventContext(e);
  const request = requestLine(e, ctx);
  const fp = String(e.key_fp || "");
  if (ctx.key === "missing" || (!ctx.key && !fp)) {
    return {
      title: "No API key was sent",
      detail: ctx.path
        ? `${request} had no X-Api-Key header and no apikey parameter.`
        : `${request || "This request"} has no recorded service prefix, client address, or key source.`,
    };
  }
  if (ctx.key_src === "both") {
    return {
      title: "API key was sent more than once",
      detail: `${request || "The request"} included more than one API key. Relayarr accepts exactly one.`,
    };
  }
  if (
    ctx.key &&
    ctx.service &&
    ctx.key !== "unrecognized" &&
    ctx.key !== "missing" &&
    ctx.key !== "shared" &&
    ctx.key !== ctx.service
  ) {
    const from = CALLER_LABELS[ctx.key] || ctx.key;
    const to = CALLER_LABELS[ctx.service] || ctx.service;
    return {
      title: `${from} key was sent to ${to}`,
      detail: fp ? `${request}. Fingerprint ${fp}.` : request,
    };
  }
  if (ctx.key === "shared") {
    return {
      title: "Shared Seerr key was not accepted",
      detail: request || e.reason || "The shared Seerr key was rejected.",
    };
  }
  if (ctx.key === "unrecognized" || fp) {
    return {
      title: "API key doesn't match a caller",
      detail: fp
        ? `${request ? `${request}. ` : ""}Fingerprint ${fp} is not a Radarr, Sonarr, or Tautulli caller key.`
        : (e.reason || request),
    };
  }
  return {
    title: "Rejected — invalid or missing API key",
    detail: e.reason || request,
  };
}

function keyDetail(e: any, ctx: Record<string, string>): string {
  const fp = String(e.key_fp || "");
  let base: string;
  if (ctx.key === "missing" || (!ctx.key && !fp)) base = "Not sent";
  else if (ctx.key === "unrecognized") base = fp ? `Unrecognized · ${fp}` : "Unrecognized";
  else if (ctx.key === "shared") base = fp ? `Shared Seerr key · ${fp}` : "Shared Seerr key";
  else if (ctx.key && CALLER_LABELS[ctx.key]) {
    const name = CALLER_LABELS[ctx.key];
    base = fp ? `Matches ${name} · ${fp}` : `Matches ${name}`;
  } else base = fp || "Not sent";
  return ctx.key_src === "both" ? `Sent more than once · ${base}` : base;
}

export function actionLabel(e: any): string {
  const ctx = eventContext(e);
  const full = ctx.path || String(e.route || "");
  if (
    (e.caller === "tautulli" || ctx.service === "tautulli" || /\/tautulli(?:\/|$)/.test(full)) &&
    /\/api\/v2\/?$/.test(full)
  ) {
    if (ctx.cmd && TAUTULLI_CMDS[ctx.cmd]) return TAUTULLI_CMDS[ctx.cmd];
    if (ctx.cmd) {
      const words = ctx.cmd.replace(/_/g, " ");
      return words.charAt(0).toUpperCase() + words.slice(1);
    }
    return "Tautulli API";
  }
  const route = String(e.route || "")
    .replace(/^\/?(?:(?:radarr|sonarr|tautulli)\/)?(?:api\/v\d+\/)?/i, "")
    .replace(/\{[^}]+\}/g, "item")
    .replace(/(^|\/)\d+(?=\/|$)/g, "$1item")
    .trim();
  const special: Record<string, string> = {
    "POST series": "Add series",
    "PUT series": "Update series",
    "DELETE series/item": "Delete series",
    "POST movie": "Add movie",
    "PUT movie": "Update movie",
    "PUT movie/item": "Update movie",
    "DELETE movie/item": "Delete movie",
    "POST command": "Run command",
    "PUT episode/monitor": "Update episode monitoring",
  };
  const hit = special[`${e.method} ${route}`];
  if (hit) return hit;
  const words = route.replace(/[_-]+/g, " ").replace(/\//g, " ").trim();
  const verb =
    e.method === "DELETE" ? "Delete"
      : e.method === "PUT" || e.method === "PATCH" ? "Update"
        : e.method === "POST" ? "Add"
          : "Fetch";
  const label = words ? `${verb} ${words}` : verb;
  return label.charAt(0).toUpperCase() + label.slice(1);
}

export function eventIds(e: any): { tmdbId: number | null; tvdbId: number | null; previewId: number | null } {
  const tmdbId = e.tmdb_id || (() => {
    const m = String(e.reason || "").match(/TMDB (\d+)/);
    return m ? Number(m[1]) : null;
  })();
  const tvdbId = e.tvdb_id || (() => {
    const m = String(e.reason || "").match(/TVDB (\d+)/);
    return m ? Number(m[1]) : null;
  })();
  const previewId = e.caller === "sonarr" ? tvdbId : tmdbId;
  return { tmdbId, tvdbId, previewId };
}

export function AuditEventDialog({
  event,
  onClose,
  onTestTitle,
  onOpenService,
}: {
  event: any | null;
  onClose: () => void;
  onTestTitle?: (service: "radarr" | "sonarr", id: number) => void;
  onOpenService?: (service: string) => void;
}) {
  if (!event) return null;

  const ok = event.kind === "success" && event.status >= 200 && event.status < 300;
  const blocked = event.kind === "denied" || event.kind === "auth-failed" || event.kind === "admin-denied";
  const authFailed = event.kind === "auth-failed" || (event.kind === "admin-denied" && Number(event.status) === 401);
  const ctx = eventContext(event);
  const headline = authFailed ? authCopy(event) : null;
  const action = actionLabel(event);
  const { tmdbId, tvdbId, previewId } = eventIds(event);
  const tmdbUrl = tmdbId
    ? `https://www.themoviedb.org/${event.caller === "sonarr" ? "tv" : "movie"}/${tmdbId}`
    : null;
  const serviceLabel = CALLER_LABELS[event.caller] || event.caller || "Unknown";
  const serviceIcon = SERVICE_ICONS[event.caller];
  const heading = event.title
    ? (blocked ? `${action}: ${event.title}` : event.title)
    : (blocked ? `${action} (blocked)` : action);

  return (
    <Dialog open={!!event} onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <div className="flex items-start gap-3.5 pr-6">
            {event.poster_url ? (
              <img
                src={event.poster_url}
                alt=""
                className="h-24 w-16 shrink-0 rounded-md border object-cover shadow-xs"
              />
            ) : (
              <span className="flex h-20 w-14 shrink-0 items-center justify-center rounded-md border bg-muted text-muted-foreground">
                {blocked ? (
                  <ShieldAlert className="size-6 text-destructive" />
                ) : event.caller === "sonarr" ? (
                  <Tv className="size-6" />
                ) : (
                  <Film className="size-6" />
                )}
              </span>
            )}
            <div className="min-w-0 flex-1 space-y-1.5">
              <DialogTitle className="leading-snug">
                {heading}
                {event.year ? <span className="ml-1.5 font-normal text-muted-foreground">({event.year})</span> : null}
              </DialogTitle>
              <DialogDescription className="flex flex-wrap items-center gap-1.5">
                <Badge
                  variant={ok ? "default" : blocked ? "destructive" : "secondary"}
                  className={ok ? "bg-success text-success-foreground hover:bg-success/90" : undefined}
                >
                  {ok ? `OK · ${event.status}` : blocked ? `Blocked · ${event.status}` : `${event.kind} · ${event.status}`}
                </Badge>
                <Badge variant="outline" className="gap-1.5 font-normal">
                  {serviceIcon && <img src={serviceIcon} alt="" className="size-3.5 rounded-[2px]" />}
                  {serviceLabel}
                </Badge>
                {event.caller === "sonarr" && Array.isArray(event.seasons) && event.seasons.length > 0 && (
                  <Badge variant="secondary" className="font-normal">{formatSeasons(event.seasons)}</Badge>
                )}
              </DialogDescription>
            </div>
          </div>
        </DialogHeader>

        {blocked && (
          <div className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2.5 text-xs">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-destructive" />
            <div className="space-y-0.5">
              <p className="font-medium text-destructive">
                {headline
                  ? headline.title
                  : `Stopped by gateway policy (${event.method || "request"} blocked)`}
              </p>
              <p className="text-muted-foreground">
                {headline
                  ? headline.detail
                  : (event.reason || `HTTP ${event.status} returned before reaching ${serviceLabel}.`)}
              </p>
            </div>
          </div>
        )}

        <dl className="grid grid-cols-[120px_1fr] gap-x-3 gap-y-2 rounded-lg border bg-muted/30 p-3.5 text-xs">
          <dt className="text-muted-foreground">Action</dt>
          <dd className="font-medium">{action}</dd>

          <dt className="text-muted-foreground">HTTP request</dt>
          <dd className="break-all font-mono">
            {event.method || "—"} {ctx.path || event.route || "—"}
          </dd>

          {ctx.cmd && (
            <>
              <dt className="text-muted-foreground">Command</dt>
              <dd className="font-mono">{ctx.cmd}</dd>
            </>
          )}

          {(ctx.forwarded || ctx.client) && (
            <>
              <dt className="text-muted-foreground">From</dt>
              <dd className="break-all font-mono">
                {ctx.forwarded && ctx.client && ctx.forwarded !== ctx.client
                  ? `${ctx.forwarded} via ${ctx.client}`
                  : (ctx.forwarded || ctx.client)}
              </dd>
            </>
          )}

          {ctx.host && (
            <>
              <dt className="text-muted-foreground">Host</dt>
              <dd className="break-all font-mono">{ctx.host}</dd>
            </>
          )}

          {ctx.ua && (
            <>
              <dt className="text-muted-foreground">User agent</dt>
              <dd className="break-all">{ctx.ua}</dd>
            </>
          )}

          <dt className="text-muted-foreground">Time</dt>
          <dd>
            {fmtTs(event.ts)} <span className="text-muted-foreground">({fmtRelativeTs(event.ts)})</span>
          </dd>

          <dt className="text-muted-foreground">Service</dt>
          <dd className="flex items-center gap-1.5">
            {serviceIcon && <img src={serviceIcon} alt="" className="size-3.5 rounded-[2px]" />}
            <span>{serviceLabel}</span>
          </dd>

          {event.requested_by && (
            <>
              <dt className="text-muted-foreground">Requested by</dt>
              <dd>
                {event.seerr_user_url ? (
                  <a href={event.seerr_user_url} target="_blank" rel="noreferrer" className="font-medium underline-offset-2 hover:underline">
                    {event.requested_by}
                  </a>
                ) : (
                  <span className="font-medium">{event.requested_by}</span>
                )}
              </dd>
            </>
          )}

          {(tmdbId || tvdbId || event.arr_id) && (
            <>
              <dt className="text-muted-foreground">Media IDs</dt>
              <dd className="flex flex-wrap gap-1.5 font-mono">
                {tmdbId && <span className="rounded bg-background px-1.5 py-0.5 border">TMDB {tmdbId}</span>}
                {tvdbId && <span className="rounded bg-background px-1.5 py-0.5 border">TVDB {tvdbId}</span>}
                {event.arr_id && (
                  <span className="rounded bg-background px-1.5 py-0.5 border">
                    {event.caller === "sonarr" ? "Sonarr" : "Radarr"} #{event.arr_id}
                  </span>
                )}
              </dd>
            </>
          )}

          {(event.profile_applied || event.profile_submitted || event.rule_name) && (
            <>
              <dt className="text-muted-foreground">Quality decision</dt>
              <dd className="flex flex-wrap items-center gap-1.5">
                {event.upgraded ? (
                  <Badge variant="outline" className="gap-1 border-emerald-500/35 bg-emerald-500/15 text-[11px] text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                    <ArrowUpRight className="size-3" />
                    {event.profile_submitted ? `${event.profile_submitted} → ` : ""}
                    {event.profile_applied || "Upgraded"}
                  </Badge>
                ) : (
                  <Badge variant="outline" className="border-sky-500/35 bg-sky-500/15 text-[11px] text-sky-700 dark:bg-sky-500/20 dark:text-sky-300">
                    {event.profile_applied || event.profile_submitted}
                  </Badge>
                )}
                {event.rule_name && <span className="text-muted-foreground">via {event.rule_name}</span>}
              </dd>
            </>
          )}

          {!headline && event.reason && (
            <>
              <dt className="text-muted-foreground">Reason</dt>
              <dd className="break-words">{event.reason}</dd>
            </>
          )}

          <dt className="text-muted-foreground">{blocked ? "API key" : "Caller key fp"}</dt>
          <dd className="break-all font-mono text-muted-foreground">
            {blocked ? keyDetail(event, ctx) : (event.key_fp || "—")}
          </dd>
        </dl>

        <DialogFooter className="flex-wrap gap-2 sm:justify-between">
          <div className="flex flex-wrap gap-2">
            {onTestTitle && (event.caller === "radarr" || event.caller === "sonarr") && previewId ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  onClose();
                  onTestTitle(event.caller, previewId);
                }}
              >
                <FlaskConical className="size-3.5" /> Test in Rules
              </Button>
            ) : null}
            {blocked && onOpenService && ["radarr", "sonarr", "tautulli"].includes(event.caller) ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  onClose();
                  onOpenService(event.caller);
                }}
              >
                <Settings2 className="size-3.5" /> API Actions
              </Button>
            ) : null}
            {tmdbUrl && (
              <Button type="button" variant="outline" size="sm" asChild>
                <a href={tmdbUrl} target="_blank" rel="noreferrer">
                  <ExternalLink className="size-3.5" /> TMDB
                </a>
              </Button>
            )}
            {event.seerr_url && (
              <Button type="button" variant="outline" size="sm" asChild>
                <a href={event.seerr_url} target="_blank" rel="noreferrer">
                  <ExternalLink className="size-3.5" /> Seerr
                </a>
              </Button>
            )}
          </div>
          <Button type="button" size="sm" onClick={onClose}>Close</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
