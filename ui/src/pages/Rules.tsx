import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  FlaskConical,
  Folder,
  GripVertical,
  Loader2,
  Pencil,
  Plus,
  ShieldBan,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { HoverCard, HoverCardContent, HoverCardTrigger } from "@/components/ui/hover-card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SearchCombobox } from "@/components/SearchCombobox";
import {
  ConditionValue,
  OP_LABELS,
  RADARR_FIELDS,
  SONARR_FIELDS,
  chipText,
  conditionText,
  convertConditionValue,
  defaultOpForField,
  defaultValueFor,
  fieldLabel,
  formatValue,
  opsForField,
  parseConditionValue,
  type Cond,
} from "@/components/RuleConditionValue";
import { api, fmtRelativeTs, fmtTs, type SearchHit } from "@/api";

const UPGRADED_PILL = "border-emerald-500/35 bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300";
const DEFAULT_PILL = "border-sky-500/35 bg-sky-500/15 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300";

interface RuleTemplate {
  label: string;
  subtitle: string;
  description: string;
  name: string;
  match: "all" | "any";
  actionType: "apply_profile" | "keep_default";
  conditions: Cond[];
}

const TEMPLATES: Record<"radarr" | "sonarr", RuleTemplate[]> = {
  radarr: [
    {
      label: "Top IMDb",
      subtitle: "IMDb ≥ 7.5 · 50k+ votes",
      description: "Upgrades widely voted, highly rated movies using the IMDb score Radarr stores.",
      name: "Top IMDb",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "50000" },
      ],
    },
    {
      label: "Top TMDB",
      subtitle: "TMDB ≥ 7.5 · 2k+ votes",
      description: "Upgrades highly rated movies using the TMDB score Radarr stores.",
      name: "Top TMDB",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "2000" },
      ],
    },
    {
      label: "Top IMDb + TMDB",
      subtitle: "IMDb ≥ 7.5 · TMDB ≥ 7.5",
      description: "Upgrades movies that score highly on both the IMDb and TMDB scores Radarr stores.",
      name: "Top Rated",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "50000" },
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "2000" },
      ],
    },
    {
      label: "Rotten Tomatoes",
      subtitle: "Tomatometer ≥ 80",
      description: "Upgrades movies with a Rotten Tomatoes score of 80 or higher from Radarr.",
      name: "Rotten Tomatoes",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "rotten_tomatoes", op: "gte", value: "80" }],
    },
    {
      label: "Metacritic",
      subtitle: "Metascore ≥ 70",
      description: "Upgrades movies with a Metacritic score of 70 or higher from Radarr.",
      name: "Metacritic",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "metacritic", op: "gte", value: "70" }],
    },
    {
      label: "Top Trakt",
      subtitle: "Trakt ≥ 8 · 1k+ votes",
      description: "Upgrades movies using the Trakt score and vote count Radarr stores.",
      name: "Top Trakt",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "trakt_rating", op: "gte", value: "8" },
        { field: "trakt_votes", op: "gte", value: "1000" },
      ],
    },
    {
      label: "New Releases",
      subtitle: "Released within 180 days",
      description: "Upgrades newly released movies within 180 days of their release date.",
      name: "New Releases",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "release_age_days", op: "lte", value: "180" }],
    },
  ],
  sonarr: [
    {
      label: "Top rated",
      subtitle: "Rating ≥ 7.5 · 25k+ votes",
      description: "Upgrades widely voted, highly rated series using the rating Sonarr stores.",
      name: "Top rated",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "25000" },
      ],
    },
    {
      label: "New Series",
      subtitle: "Current year or newer",
      description: "Upgrades newly premiered series from the current year or newer.",
      name: "New Series",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "is_current_year", op: "is_true", value: "" }],
    },
  ],
};
const byPriority = (a: any, b: any) => (a.priority ?? 100) - (b.priority ?? 100) || String(a.name || "").localeCompare(String(b.name || ""));
const nextPriority = (list: any[]) => (list.length ? Math.max(...list.map((r) => r.priority ?? 100)) + 10 : 10);

function RuleForm({ service, profiles, rootFolders, initialRule, appendPriority, onSaved, onCancel }: {
  service: "radarr" | "sonarr";
  profiles: any[];
  rootFolders: string[];
  initialRule: any | null;
  appendPriority: number;
  onSaved: () => Promise<void> | void;
  onCancel: () => void;
}) {
  const fields = service === "radarr" ? RADARR_FIELDS : SONARR_FIELDS;
  const [name, setName] = useState(initialRule?.name || "");
  const [enabled, setEnabled] = useState(initialRule?.enabled !== false);
  const [matchMode, setMatchMode] = useState<"all" | "any">(initialRule?.match === "any" ? "any" : "all");
  const [actionType, setActionType] = useState<"apply_profile" | "keep_default">(
    initialRule?.action?.type === "keep_default" ? "keep_default" : "apply_profile"
  );
  const [profileId, setProfileId] = useState(initialRule?.action?.profile_id ? String(initialRule.action.profile_id) : "");
  const [rootFolder, setRootFolder] = useState(initialRule?.action?.root_folder || "");
  const [conds, setConds] = useState<Cond[]>(() =>
    (initialRule?.conditions?.length
      ? initialRule.conditions.map((c: any) => ({
          field: c.field,
          op: c.op,
          value: Array.isArray(c.value) ? c.value : c.op === "is_true" || c.op === "is_false" ? "" : String(c.value ?? ""),
        }))
      : [{ field: service === "radarr" ? "imdb_rating" : "imdb_rating", op: "gte", value: "" }])
  );
  const [busy, setBusy] = useState(false);
  const [testOpen, setTestOpen] = useState(false);
  const [testHit, setTestHit] = useState<SearchHit | null>(null);
  const [testBusy, setTestBusy] = useState(false);
  const [testRes, setTestRes] = useState<any>(null);
  const [appliedTemplate, setAppliedTemplate] = useState<string | null>(null);
  const isEdit = Boolean(initialRule?.id);

  function applyTemplate(tpl: RuleTemplate) {
    setName(tpl.name);
    setMatchMode(tpl.match);
    setActionType(tpl.actionType);
    setConds(tpl.conditions.map((c) => ({ ...c })));
    setAppliedTemplate(tpl.name);
    setTestRes(null);
  }

  function buildPayload() {
    let action: Record<string, unknown>;
    if (actionType === "keep_default") {
      action = { type: "keep_default" };
    } else {
      const profile = profiles.find((p) => String(p.id) === String(profileId));
      if (!profile) throw new Error("Pick a target profile first");
      action = { type: "apply_profile", profile_id: profile.id, profile_name: profile.name };
    }
    if (rootFolder) action.root_folder = rootFolder;
    return {
      service,
      name: name.trim() || "Draft rule",
      priority: initialRule?.priority ?? appendPriority,
      enabled,
      match: matchMode,
      conditions: conds.map((c) => ({
        field: c.field,
        op: c.op,
        value: parseConditionValue(c.field, service, fields[c.field], c.op, c.value),
      })),
      action,
    };
  }

  async function runDraftTestFor(hit: SearchHit) {
    let draft: any;
    try {
      draft = buildPayload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      return;
    }
    setTestBusy(true);
    try {
      const body = service === "radarr"
        ? { service, tmdb_id: hit.id, draft_rule: draft }
        : { service, tvdb_id: hit.id, draft_rule: draft };
      setTestRes(await api.preview(body));
    } catch (err) {
      toast.error(String(err));
      setTestRes(null);
    } finally {
      setTestBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    let payload: any;
    try {
      payload = buildPayload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      return;
    }
    setBusy(true);
    try {
      if (isEdit) {
        await api.updateRule(initialRule.id, payload);
        toast.success(`Rule “${name}” updated`);
      } else {
        await api.createRule(payload);
        toast.success(`Rule “${name}” saved`);
      }
      await onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy(false);
    }
  }

  const selectedProfile = profiles.find((p) => String(p.id) === String(profileId));
  const canSubmit = Boolean(name.trim()) && (actionType === "keep_default" || Boolean(profileId)) && !busy;

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-4 py-4 sm:px-5">
        {/* Starter templates (new rule only) */}
        {!isEdit && TEMPLATES[service].length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Starter templates</span>
              <span className="hidden text-[11px] text-muted-foreground sm:inline">Hover to inspect · click to fill</span>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {TEMPLATES[service].map((tpl) => {
                const active = appliedTemplate === tpl.name;
                return (
                  <HoverCard key={tpl.name} openDelay={150} closeDelay={100}>
                    <HoverCardTrigger asChild>
                      <button
                        type="button"
                        onClick={() => applyTemplate(tpl)}
                        className={`flex flex-col items-start rounded-lg border px-3 py-2 text-left transition-colors ${
                          active
                            ? "border-emerald-500/50 bg-emerald-500/10"
                            : "bg-card hover:border-foreground/25 hover:bg-muted/40"
                        }`}
                      >
                        <div className="flex w-full items-center justify-between gap-1 text-xs font-medium">
                          <span className="truncate">{tpl.label}</span>
                          {active && <Check className="size-3.5 shrink-0 text-emerald-500" />}
                        </div>
                        <p className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">{tpl.subtitle}</p>
                      </button>
                    </HoverCardTrigger>
                    <HoverCardContent align="start" className="w-[min(20rem,calc(100vw-2rem))]">
                      <div className="flex flex-col gap-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold">{tpl.name}</span>
                          <Badge variant="outline" className={`text-[11px] font-normal ${tpl.actionType === "keep_default" ? DEFAULT_PILL : UPGRADED_PILL}`}>
                            {tpl.actionType === "keep_default" ? "Keep default" : "Upgrade profile"}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground">{tpl.description}</p>
                        <div className="rounded-md border bg-muted/40 px-2.5 py-2 text-xs">
                          <div className="mb-1 text-[11px] font-medium text-muted-foreground">
                            Matches {tpl.match === "any" ? "any" : "all"} of:
                          </div>
                          <ul className="flex flex-col gap-1 font-mono text-[11px]">
                            {tpl.conditions.map((c, idx) => (
                              <li key={idx}>
                                {fieldLabel(c.field, service)} {OP_LABELS[c.op] || c.op} {Array.isArray(c.value) ? c.value.join(", ") : c.value}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </HoverCardContent>
                  </HoverCard>
                );
              })}
            </div>
          </div>
        )}

        {/* Rule name & enabled toggle */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="min-w-0 flex-1 space-y-1.5">
            <Label htmlFor="rule-name" className="text-xs font-medium text-muted-foreground">Rule name</Label>
            <Input
              id="rule-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              placeholder="e.g. Top IMDb, Favorite Directors"
            />
          </div>
          <label
            htmlFor="rule-enabled"
            className="flex h-9 shrink-0 cursor-pointer items-center justify-between gap-3 rounded-md border bg-muted/20 px-3 text-sm sm:justify-start"
          >
            <span className="text-xs font-medium">Enabled</span>
            <Switch id="rule-enabled" checked={enabled} onCheckedChange={setEnabled} />
          </label>
        </div>

        {/* Section 1: When (Conditions) */}
        <div className="space-y-3 rounded-xl border bg-muted/20 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">When</h3>
              <p className="text-xs text-muted-foreground">
                {matchMode === "all" ? "Every condition below must match." : "At least one condition below must match."}
              </p>
            </div>
            <div className="inline-flex rounded-lg border bg-background p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setMatchMode("all")}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  matchMode === "all" ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                All (AND)
              </button>
              <button
                type="button"
                onClick={() => setMatchMode("any")}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  matchMode === "any" ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Any (OR)
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {conds.map((c, i) => (
              <div key={i} className="flex flex-col gap-2 rounded-lg border bg-card p-2.5 sm:flex-row sm:items-start">
                <div className="grid grid-cols-1 gap-2 sm:flex sm:shrink-0 sm:items-center">
                  <Select
                    value={c.field}
                    onValueChange={(v) => {
                      const nextOp = defaultOpForField(v, fields[v]);
                      setConds(
                        conds.map((x, j) =>
                          j === i ? { field: v, op: nextOp, value: defaultValueFor(nextOp) } : x,
                        ),
                      );
                    }}
                  >
                    <SelectTrigger className="w-full sm:w-52"><SelectValue /></SelectTrigger>
                    <SelectContent>{Object.keys(fields).filter((f) => service !== "sonarr" || (f !== "rating" && f !== "votes") || c.field === f).map((f) => <SelectItem key={f} value={f}>{fieldLabel(f, service)}</SelectItem>)}</SelectContent>
                  </Select>
                  <Select
                    value={c.op}
                    onValueChange={(v) =>
                      setConds(
                        conds.map((x, j) =>
                          j === i
                            ? { ...x, op: v, value: convertConditionValue(fields[x.field], x.op, v, x.value) }
                            : x,
                        ),
                      )
                    }
                  >
                    <SelectTrigger className="w-full sm:w-40"><SelectValue /></SelectTrigger>
                    <SelectContent>{opsForField(c.field, fields[c.field]).map((op) => <SelectItem key={op} value={op}>{OP_LABELS[op] || op}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="flex min-w-0 flex-1 items-start gap-2">
                  <ConditionValue
                    service={service}
                    cond={c}
                    profiles={profiles}
                    onChange={(v) => setConds(conds.map((x, j) => j === i ? { ...x, value: v } : x))}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    className="ml-auto shrink-0 text-muted-foreground hover:text-destructive"
                    onClick={() => setConds(conds.filter((_, j) => j !== i))}
                    disabled={conds.length === 1}
                    aria-label="Remove condition"
                  >
                    <X className="size-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              const f = "imdb_rating";
              const op = defaultOpForField(f, fields[f]);
              setConds([...conds, { field: f, op, value: defaultValueFor(op) }]);
            }}
          >
            <Plus className="size-3.5" /> Add condition
          </Button>
        </div>

        {/* Section 2: Then (Action) */}
        <div className="space-y-3 rounded-xl border bg-muted/20 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Then</h3>
              <p className="text-xs text-muted-foreground">
                {actionType === "apply_profile"
                  ? "Override the quality profile submitted by Seerr."
                  : "Keep Seerr's submitted profile and stop checking lower rules."}
              </p>
            </div>
            <div className="inline-flex rounded-lg border bg-background p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setActionType("apply_profile")}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  actionType === "apply_profile" ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Upgrade profile
              </button>
              <button
                type="button"
                onClick={() => setActionType("keep_default")}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  actionType === "keep_default" ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Keep default
              </button>
            </div>
          </div>

          <div className={`grid gap-3 ${rootFolders.length > 0 ? "sm:grid-cols-2" : ""}`}>
            {actionType === "apply_profile" ? (
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">Target quality profile</Label>
                <Select value={profileId} onValueChange={setProfileId} required>
                  <SelectTrigger><SelectValue placeholder="Select profile…" /></SelectTrigger>
                  <SelectContent>
                    {profiles.map((p: any) => <SelectItem key={p.id} value={String(p.id)}>{p.name}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            ) : (
              <div className="flex items-center gap-2 rounded-lg border bg-card px-3 py-2.5 text-xs text-muted-foreground">
                <ShieldBan className="size-4 shrink-0 text-sky-500" />
                <span>Prevents lower-priority rules from upgrading matching titles.</span>
              </div>
            )}
            {rootFolders.length > 0 && (
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">Root folder override (optional)</Label>
                <Select value={rootFolder || "__keep__"} onValueChange={(v) => setRootFolder(v === "__keep__" ? "" : v)}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__keep__">Keep submitted root folder</SelectItem>
                    {rootFolders.map((rf) => <SelectItem key={rf} value={rf}>{rf}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            )}
          </div>
        </div>

        {/* Collapsible draft tester — stays out of the way until opened */}
        <div className="rounded-xl border bg-muted/15">
          <button
            type="button"
            onClick={() => setTestOpen((o) => !o)}
            className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            <span className="flex items-center gap-2">
              <FlaskConical className="size-3.5" />
              Test this rule against a {service === "radarr" ? "movie" : "series"} before saving
            </span>
            {testOpen ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
          </button>
          {testOpen && (
            <div className="space-y-3 border-t px-3.5 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <SearchCombobox
                  value={testHit ? testHit.name : ""}
                  onChange={(n) => { if (!n) { setTestHit(null); setTestRes(null); } }}
                  onSelectHit={(h) => { setTestHit(h); void runDraftTestFor(h); }}
                  fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
                  placeholder={service === "radarr" ? "Search movie or enter TMDB ID…" : "Search series or enter TVDB ID…"}
                  className="w-full sm:flex-1"
                />
                {testHit && (
                  <Button type="button" variant="outline" size="sm" onClick={() => void runDraftTestFor(testHit)} disabled={testBusy}>
                    {testBusy ? <Loader2 className="size-3.5 animate-spin" /> : "Re-test"}
                  </Button>
                )}
              </div>
              {testBusy && !testRes && (
                <p className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Loader2 className="size-3.5 animate-spin" /> Evaluating draft…
                </p>
              )}
              {testRes && (
                <div className="space-y-2 rounded-lg border bg-card p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">{testRes.title}</span>
                    {testRes.rules_trace?.[0]?.matched ? (
                      <Badge variant="outline" className={`gap-1 ${UPGRADED_PILL}`}><Check className="size-3" />Would match</Badge>
                    ) : (
                      <Badge variant="secondary">Would not match</Badge>
                    )}
                  </div>
                  <div className="divide-y">
                    {(testRes.rules_trace?.[0]?.checks || []).map((c: any, ci: number) => (
                      <div key={ci} className="flex flex-wrap items-center justify-between gap-2 py-1.5 first:pt-0 last:pb-0">
                        <span className="text-foreground/90">{conditionText(c, service, profiles)}</span>
                        <span className="flex items-center gap-1.5 text-muted-foreground">
                          <span className="max-w-44 truncate font-mono text-[11px]" title={formatValue(c.actual, c.field, profiles)}>
                            {formatValue(c.actual, c.field, profiles)}
                          </span>
                          {c.pass
                            ? <Check className="size-3.5 shrink-0 text-emerald-500" />
                            : <X className="size-3.5 shrink-0 text-destructive/70" />}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Pinned mobile-safe footer */}
      <div className="flex shrink-0 items-center justify-between gap-3 border-t bg-muted/40 px-4 py-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] sm:px-5">
        <span className="hidden truncate text-xs text-muted-foreground sm:inline">
          {conds.length} condition{conds.length === 1 ? "" : "s"} ({matchMode.toUpperCase()})
          {actionType === "keep_default"
            ? " → Keep default"
            : selectedProfile
              ? ` → ${selectedProfile.name}`
              : ""}
        </span>
        <div className="ml-auto flex items-center gap-2">
          <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
          <Button type="submit" disabled={!canSubmit}>{isEdit ? "Save changes" : "Save rule"}</Button>
        </div>
      </div>
    </form>
  );
}

/** Clean modal for testing any movie/series against the active rule list. */
function TestRulesDialog({ service, profiles, open, onOpenChange, initialId }: {
  service: "radarr" | "sonarr";
  profiles: any[];
  open: boolean;
  onOpenChange: (o: boolean) => void;
  initialId?: number;
}) {
  const [hit, setHit] = useState<SearchHit | null>(null);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<any>(null);

  async function runFor(id: number) {
    setBusy(true);
    try {
      const body = service === "radarr" ? { service, tmdb_id: id } : { service, tvdb_id: id };
      setPreview(await api.preview(body));
    } catch (err) {
      toast.error(String(err));
      setPreview(null);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!open) return;
    if (initialId) {
      setHit(null);
      void runFor(initialId);
    }
  }, [open, initialId, service]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[calc(100dvh-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-h-[85dvh] sm:max-w-xl">
        <DialogHeader className="shrink-0 border-b px-4 py-3.5 pr-12 sm:px-5">
          <DialogTitle className="flex items-center gap-2">
            <FlaskConical className="size-4 text-muted-foreground" />
            Test {service === "radarr" ? "movie" : "series"} rules
          </DialogTitle>
          <DialogDescription>
            Pick a title (or type a {service === "radarr" ? "TMDB" : "TVDB"} ID) to see which rule matches first.
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain px-4 py-4 sm:px-5">
          <div className="flex items-center gap-2">
            <SearchCombobox
              value={hit ? hit.name : ""}
              onChange={(n) => { if (!n) { setHit(null); setPreview(null); } }}
              onSelectHit={(h) => { setHit(h); void runFor(h.id); }}
              fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
              placeholder={service === "radarr" ? "Search movies or enter TMDB ID…" : "Search series or enter TVDB ID…"}
              className="w-full flex-1"
            />
          </div>

          {busy && (
            <div className="flex items-center justify-center gap-2 py-8 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> Evaluating rules…
            </div>
          )}

          {!busy && !preview && (
            <div className="rounded-xl border border-dashed px-4 py-8 text-center text-xs text-muted-foreground">
              Search for any {service === "radarr" ? "movie" : "series"} above to simulate your active rules in priority order.
            </div>
          )}

          {!busy && preview && (
            <div className="space-y-3">
              {/* Outcome summary banner */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/25 px-3.5 py-3">
                <div className="min-w-0">
                  <div className="truncate font-semibold">{preview.title}</div>
                  {preview.rule_applied ? (
                    <p className="text-xs text-muted-foreground">Matched rule “{preview.rule_applied}”</p>
                  ) : (
                    <p className="text-xs text-muted-foreground">No rule matched — submitted profile kept</p>
                  )}
                </div>
                {preview.final_profile?.profile_name ? (
                  <Badge variant="outline" className={`gap-1 ${UPGRADED_PILL}`}>
                    <ArrowUpRight className="size-3" />
                    {preview.final_profile.profile_name}
                  </Badge>
                ) : (
                  <Badge variant="outline" className={DEFAULT_PILL}>
                    Default kept
                  </Badge>
                )}
              </div>

              {preview.final_profile?.note && (
                <p className="text-xs text-muted-foreground">{preview.final_profile.note}</p>
              )}

              {/* Rule-by-rule trace */}
              <div className="space-y-2">
                {(preview.rules_trace || []).map((t: any, ti: number) => (
                  <div
                    key={t.id || `${t.rule}-${ti}`}
                    className={`rounded-lg border px-3 py-2.5 ${
                      t.matched ? "border-emerald-500/40 bg-emerald-500/5" : "bg-card"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium">{t.rule}</span>
                      {t.matched ? (
                        <Badge variant="outline" className={`gap-1 text-[11px] ${UPGRADED_PILL}`}>
                          <Check className="size-3" /> Matched
                        </Badge>
                      ) : t.skipped ? (
                        <Badge variant="secondary" className="text-[11px] font-normal">Disabled</Badge>
                      ) : (
                        <span className="text-xs text-muted-foreground">No match</span>
                      )}
                    </div>
                    {(t.checks || []).length > 0 && (
                      <ul className="mt-2 divide-y border-t pt-1.5">
                        {t.checks.map((c: any, i: number) => (
                          <li key={i} className="flex flex-wrap items-center justify-between gap-2 py-1 text-xs first:pt-0 last:pb-0">
                            <span className="text-foreground/90">{conditionText(c, service, profiles)}</span>
                            <span className="flex items-center gap-1.5 text-muted-foreground">
                              <span className="max-w-44 truncate font-mono text-[11px]" title={formatValue(c.actual, c.field, profiles)}>
                                {formatValue(c.actual, c.field, profiles)}
                              </span>
                              {c.pass
                                ? <Check className="size-3.5 shrink-0 text-emerald-500" />
                                : <X className="size-3.5 shrink-0 text-destructive/70" />}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

function SortableRuleRow({ rule, service, profiles, stat, onEdit, onDelete, onDuplicate, onToggle }: {
  rule: any;
  service: "radarr" | "sonarr";
  profiles: any[];
  stat?: { hits: number; last_ts: number };
  onEdit: (r: any) => void;
  onDelete: (r: any) => void;
  onDuplicate: (r: any) => void;
  onToggle: (r: any, enabled: boolean) => void;
}) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: rule.id });
  return (
    <TableRow
      ref={setNodeRef}
      style={{ transform: CSS.Transform.toString(transform), transition }}
      className={`${rule.enabled === false ? "opacity-60" : ""} ${isDragging ? "relative z-10 bg-muted/60" : ""}`}
    >
      <TableCell className="w-8 pr-0">
        <Button type="button" variant="ghost" size="icon-xs" className="cursor-grab touch-none" aria-label={`Reorder ${rule.name}`} {...attributes} {...listeners}>
          <GripVertical />
        </Button>
      </TableCell>
      <TableCell>
        <div className="font-medium">{rule.name}</div>
        <div className="text-xs text-muted-foreground" title={stat?.last_ts ? `Last matched ${fmtTs(stat.last_ts)}` : undefined}>
          {stat?.hits ? `Matched ${stat.hits}× · ${fmtRelativeTs(stat.last_ts)}` : "No matches yet"}
        </div>
      </TableCell>
      <TableCell>
        {(rule.conditions || []).length ? (
          <div className="flex flex-wrap items-center gap-1">
            {rule.match === "any" && (
              <Badge variant="outline" className="px-1.5 py-0 text-[10px] uppercase">ANY</Badge>
            )}
            {(rule.conditions || []).slice(0, 2).map((c: any, i: number) => (
              <span key={i} title={conditionText(c, service, profiles)} className="rounded-md bg-muted px-2 py-0.5 text-xs text-foreground/80">
                {chipText(c, service, profiles)}
              </span>
            ))}
            {(rule.conditions || []).length > 2 && (
              <span title={(rule.conditions || []).slice(2).map((c: any) => conditionText(c, service, profiles)).join(rule.match === "any" ? " OR " : " AND ")} className="rounded-md bg-muted px-2 py-0.5 text-xs text-foreground/80">
                +{(rule.conditions || []).length - 2}
              </span>
            )}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">No conditions</span>
        )}
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1">
          {rule.action?.type === "keep_default" ? (
            <Badge variant="outline" className={`gap-1 ${DEFAULT_PILL}`}><ShieldBan className="size-3" />Keep default</Badge>
          ) : (
            <Badge variant="outline" className={`gap-1 ${UPGRADED_PILL}`}>
              <ArrowUpRight className="size-3" />
              {rule.action?.profile_name}
            </Badge>
          )}
          {rule.action?.root_folder && (
            <Badge variant="outline" className="gap-1 font-mono text-[11px]"><Folder className="size-3" />{rule.action.root_folder}</Badge>
          )}
        </div>
      </TableCell>
      <TableCell>
        <Switch checked={rule.enabled !== false} onCheckedChange={(v) => onToggle(rule, v)} aria-label={`Enable ${rule.name}`} />
      </TableCell>
      <TableCell>
        <span className="flex justify-end gap-1">
          <Button variant="ghost" size="icon-sm" onClick={() => onDuplicate(rule)} aria-label={`Duplicate ${rule.name}`}><Copy className="size-3.5" /></Button>
          <Button variant="ghost" size="icon-sm" onClick={() => onEdit(rule)} aria-label={`Edit ${rule.name}`}><Pencil className="size-3.5" /></Button>
          <Button variant="ghost" size="icon-sm" onClick={() => onDelete(rule)} aria-label={`Delete ${rule.name}`}><Trash2 className="size-3.5" /></Button>
        </span>
      </TableCell>
    </TableRow>
  );
}

function RulesPanel({ service, initialPreviewId, onCountChange }: { service: "radarr" | "sonarr"; initialPreviewId?: number; onCountChange?: (n: number) => void }) {
  const cachedRules = api.peek.rules(service);
  const [rules, setRules] = useState<any[]>(() => (cachedRules?.rules ? [...cachedRules.rules].sort(byPriority) : []));
  const [stats, setStats] = useState<Record<string, { hits: number; last_ts: number }>>(() => cachedRules?.stats || {});
  const [profiles, setProfiles] = useState<any[]>(() => api.peek.profiles(service)?.profiles || []);
  const [rootFolders, setRootFolders] = useState<string[]>(() => {
    const eff = api.peek.settings()?.roots_effective?.[service];
    return Array.isArray(eff) ? eff : [];
  });
  const [dialogOpen, setDialogOpen] = useState(false);
  const [testOpen, setTestOpen] = useState(false);
  const [editing, setEditing] = useState<any | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<any | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => !cachedRules);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  async function load() {
    const peek = api.peek.rules(service);
    if (peek?.rules) {
      setRules([...peek.rules].sort(byPriority));
      setStats(peek.stats || {});
      setLoading(false);
    } else {
      setLoading(true);
    }
    // Load local rules independently so slow upstream profile lookups never block the table.
    api.rules(service)
      .then((r) => {
        setRules([...(r.rules || [])].sort(byPriority));
        setStats(r.stats || {});
        setLoadError(
          r.load_error
            ? (r.load_error_detail || "rules.json could not be parsed or read; serving backup or failing closed.")
            : null
        );
      })
      .catch((e) => toast.error(String(e)))
      .finally(() => setLoading(false));

    api.profiles(service)
      .then((p) => setProfiles(p.profiles || []))
      .catch(() => {});
    api.settings()
      .then((s) => {
        const effRoots = s?.roots_effective?.[service] || [];
        setRootFolders(Array.isArray(effRoots) ? effRoots : []);
      })
      .catch(() => {});
  }
  useEffect(() => { load(); }, [service]);
  useEffect(() => { onCountChange?.(rules.length); }, [rules.length]);

  useEffect(() => {
    if (!initialPreviewId) return;
    setTestOpen(true);
  }, [initialPreviewId, service]);

  function openCreate() {
    setEditing(null);
    setDialogOpen(true);
  }
  function openEdit(rule: any) {
    setEditing(rule);
    setDialogOpen(true);
  }

  async function persistReorder(next: any[]) {
    const renumbered = next.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
    setRules(renumbered);
    try {
      const res = await api.saveRules(service, renumbered);
      setRules([...(res.rules || renumbered)].sort(byPriority));
    } catch (err) {
      toast.error(String(err));
      await load();
    }
  }

  function onDragEnd(e: DragEndEvent) {
    const { active, over } = e;
    if (!over || active.id === over.id) return;
    const oldIndex = rules.findIndex((r) => r.id === active.id);
    const newIndex = rules.findIndex((r) => r.id === over.id);
    if (oldIndex < 0 || newIndex < 0) return;
    void persistReorder(arrayMove(rules, oldIndex, newIndex));
  }

  async function toggle(rule: any, enabled: boolean) {
    setRules(rules.map((x) => (x.id === rule.id ? { ...x, enabled } : x)));
    try {
      await api.updateRule(rule.id, { ...rule, enabled });
    } catch (err) {
      toast.error(String(err));
      await load();
    }
  }

  async function duplicate(rule: any) {
    const names = new Set(rules.map((x) => x.name));
    let name = `${rule.name} copy`;
    for (let n = 2; names.has(name); n++) name = `${rule.name} copy ${n}`;
    try {
      const { id: _id, ...rest } = rule;
      await api.createRule({ ...rest, name, priority: nextPriority(rules), conditions: JSON.parse(JSON.stringify(rule.conditions || [])) });
      toast.success(`Rule “${name}” created`);
      await load();
    } catch (err) {
      toast.error(String(err));
    }
  }

  async function removeConfirmed() {
    if (!confirmDelete) return;
    const rule = confirmDelete;
    setConfirmDelete(null);
    try {
      await api.deleteRule(rule.id);
      toast.success("Rule deleted");
      await load();
    } catch (err) {
      toast.error(String(err));
    }
  }

  const enabledCount = rules.filter((r) => r.enabled !== false).length;

  return (
    <div className="flex flex-col gap-4">
      {loadError && (
        <Alert variant="destructive">
          <AlertTitle>Rules file failed to load</AlertTitle>
          <AlertDescription>{loadError}</AlertDescription>
        </Alert>
      )}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle>{service === "radarr" ? "Movie upgrade rules" : "Series upgrade rules"}</CardTitle>
            <CardDescription>
              Evaluated top to bottom; first match wins. Unmatched titles keep their submitted profile.
            </CardDescription>
            <p className="mt-1 text-xs text-muted-foreground">
              {rules.length} rule{rules.length === 1 ? "" : "s"} · {enabledCount} enabled · drag to reorder
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button variant="outline" onClick={() => setTestOpen(true)}>
              <FlaskConical className="size-4" /> Test rules
            </Button>
            <Button onClick={openCreate}>
              <Plus className="size-4" /> New rule
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="divide-y rounded-lg border" aria-busy="true" aria-label="Loading rules">
              <div className="p-3"><Skeleton className="h-10 w-full rounded-lg" /></div>
              <div className="p-3"><Skeleton className="h-10 w-full rounded-lg" /></div>
              <div className="p-3"><Skeleton className="h-10 w-full rounded-lg" /></div>
            </div>
          ) : rules.length === 0 ? (
            <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-10 text-center">
              <SlidersHorizontal className="size-6 text-muted-foreground" />
              <p className="font-medium">No rules yet</p>
              <p className="max-w-sm text-sm text-muted-foreground">
                Add a rule to automatically upgrade matching {service === "radarr" ? "movies" : "series"} to a higher quality profile.
              </p>
              <Button onClick={openCreate} className="mt-1"><Plus className="size-4" /> New rule</Button>
            </div>
          ) : (
            <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
              <SortableContext items={rules.map((r) => r.id)} strategy={verticalListSortingStrategy}>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-8"><span className="sr-only">Reorder</span></TableHead>
                      <TableHead>Rule</TableHead>
                      <TableHead>Conditions</TableHead>
                      <TableHead>Profile</TableHead>
                      <TableHead>Enabled</TableHead>
                      <TableHead><span className="sr-only">Actions</span></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r: any) => (
                      <SortableRuleRow key={r.id} rule={r} service={service} profiles={profiles} stat={stats[r.id] || stats[r.name]} onEdit={openEdit} onDelete={setConfirmDelete} onDuplicate={duplicate} onToggle={toggle} />
                    ))}
                  </TableBody>
                </Table>
              </SortableContext>
            </DndContext>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent
          className="flex max-h-[calc(100dvh-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-h-[90dvh] sm:max-w-2xl"
          onOpenAutoFocus={(e) => e.preventDefault()}
        >
          <DialogHeader className="shrink-0 border-b px-4 py-3.5 pr-12 sm:px-5">
            <DialogTitle>{editing ? "Edit rule" : "New rule"}</DialogTitle>
            <DialogDescription>
              Evaluated in list order; changes apply immediately.
            </DialogDescription>
          </DialogHeader>
          {dialogOpen && (
            <RuleForm
              key={editing?.id || "new"}
              service={service}
              profiles={profiles}
              rootFolders={rootFolders}
              initialRule={editing}
              appendPriority={nextPriority(rules)}
              onSaved={async () => { setDialogOpen(false); await load(); }}
              onCancel={() => setDialogOpen(false)}
            />
          )}
        </DialogContent>
      </Dialog>

      <TestRulesDialog
        service={service}
        profiles={profiles}
        open={testOpen}
        onOpenChange={setTestOpen}
        initialId={initialPreviewId}
      />

      <Dialog open={!!confirmDelete} onOpenChange={(o) => { if (!o) setConfirmDelete(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Delete rule?</DialogTitle>
            <DialogDescription>
              Delete “{confirmDelete?.name}”? This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setConfirmDelete(null)}>Cancel</Button>
            <Button variant="destructive" onClick={removeConfirmed}>Delete rule</Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function RulesPage({ initialService = "radarr", initialPreviewId, onServiceChange }: {
  initialService?: "radarr" | "sonarr";
  initialPreviewId?: number;
  onServiceChange?: (svc: "radarr" | "sonarr") => void;
} = {}) {
  const [svc, setSvc] = useState<"radarr" | "sonarr">(initialService);
  const [counts, setCounts] = useState<{ radarr?: number; sonarr?: number }>({});
  useEffect(() => { setSvc(initialService); }, [initialService]);
  useEffect(() => {
    api.rules().then((res) => {
      const all = Array.isArray(res?.rules) ? res.rules : [];
      setCounts({
        radarr: all.filter((r: any) => r.service === "radarr").length,
        sonarr: all.filter((r: any) => r.service === "sonarr").length,
      });
    }).catch(() => {});
  }, []);
  const report = (service: "radarr" | "sonarr") => (n: number) =>
    setCounts((c) => (c[service] === n ? c : { ...c, [service]: n }));
  return (
    <Tabs value={svc} onValueChange={(v) => { const next = v === "sonarr" ? "sonarr" : "radarr"; setSvc(next); onServiceChange?.(next); }}>
      <TabsList className="h-9! w-fit p-1">
        <TabsTrigger value="radarr" className="flex-none gap-2 px-3">
          <img src="/admin/ui/icons/radarr.ico" alt="" className="size-3.5 shrink-0 rounded-[3px]" />
          <span>Radarr movies</span>
          <Badge variant="secondary" className="h-4 min-w-5 justify-center px-1.5 text-[11px] tabular-nums">
            {counts.radarr ?? 0}
          </Badge>
        </TabsTrigger>
        <TabsTrigger value="sonarr" className="flex-none gap-2 px-3">
          <img src="/admin/ui/icons/sonarr.ico" alt="" className="size-3.5 shrink-0 rounded-[3px]" />
          <span>Sonarr series</span>
          <Badge variant="secondary" className="h-4 min-w-5 justify-center px-1.5 text-[11px] tabular-nums">
            {counts.sonarr ?? 0}
          </Badge>
        </TabsTrigger>
      </TabsList>
      <TabsContent value="radarr" className="mt-4"><RulesPanel service="radarr" initialPreviewId={svc === "radarr" ? initialPreviewId : undefined} onCountChange={report("radarr")} /></TabsContent>
      <TabsContent value="sonarr" className="mt-4"><RulesPanel service="sonarr" initialPreviewId={svc === "sonarr" ? initialPreviewId : undefined} onCountChange={report("sonarr")} /></TabsContent>
    </Tabs>
  );
}
