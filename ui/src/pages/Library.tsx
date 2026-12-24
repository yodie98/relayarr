import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  Loader2,
  Play,
  Plus,
  Search,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/api";

type Service = "radarr" | "sonarr";
type Mode = "reset_all" | "only_from_baseline" | "only_to_baseline";
type Kind = "int" | "float" | "str" | "bool" | "list_str" | "list_int";
type PreviewFilter = "change" | "all" | "kept_by_rule" | "unchanged" | "excluded";

const RADARR_FIELDS: Record<string, Kind> = {
  tmdb_id: "int", imdb_id: "str", title: "str", year: "int", release_age_days: "int", is_current_year: "bool",
  rating: "float", votes: "int", imdb_rating: "float", imdb_votes: "int",
  trakt_rating: "float", trakt_votes: "int", metacritic: "float", rotten_tomatoes: "float",
  runtime: "int", popularity: "float", original_language: "str",
  genre: "list_str", studio_id: "list_int", studio: "list_str",
  collection_id: "int", director: "list_str", cast: "list_str",
  in_approved_snapshot: "bool", adult: "bool",
};

const SONARR_FIELDS: Record<string, Kind> = {
  tvdb_id: "int", tvmaze_id: "int", tvrage_id: "int", imdb_id: "str", tmdb_id: "int", title: "str", year: "int",
  rating: "float", votes: "int", imdb_rating: "float", imdb_votes: "int",
  is_current_year: "bool", genre: "list_str", network: "str",
  seasons_count: "int", monitored_seasons_count: "int", requested_profile_id: "int",
};

const NUM_CMP = ["eq", "ne", "gt", "gte", "lt", "lte"];
const ID_OPS = ["eq", "ne", "in_list"];
const LIST_OPS = ["contains", "not_contains", "contains_any", "contains_all"];
const FIELD_OPS: Record<string, string[]> = {
  tmdb_id: ID_OPS, tvdb_id: ID_OPS, tvmaze_id: ID_OPS, tvrage_id: ID_OPS, imdb_id: ID_OPS, collection_id: ID_OPS, requested_profile_id: ID_OPS,
  title: ["eq", "ne", "contains"], network: ["eq", "ne", "contains"],
  original_language: ["eq", "ne", "in_list"],
  year: NUM_CMP, release_age_days: NUM_CMP, votes: NUM_CMP, imdb_votes: NUM_CMP, trakt_votes: NUM_CMP, runtime: NUM_CMP,
  seasons_count: NUM_CMP, monitored_seasons_count: NUM_CMP,
  rating: NUM_CMP, imdb_rating: NUM_CMP, trakt_rating: NUM_CMP, metacritic: NUM_CMP, rotten_tomatoes: NUM_CMP, popularity: NUM_CMP,
  genre: LIST_OPS, studio_id: LIST_OPS, studio: LIST_OPS, director: LIST_OPS, cast: LIST_OPS,
  in_approved_snapshot: ["is_true", "is_false"], adult: ["is_true", "is_false"], is_current_year: ["is_true", "is_false"],
};

const FIELD_LABELS: Record<string, string> = {
  tmdb_id: "TMDB ID", tvdb_id: "TVDB ID", tvmaze_id: "TVmaze ID", tvrage_id: "TVRage ID", imdb_id: "IMDb ID", title: "Title", year: "Year",
  release_age_days: "Release age (days)", is_current_year: "Current year or newer",
  rating: "TMDB rating", votes: "TMDB votes", imdb_rating: "IMDb rating", imdb_votes: "IMDb votes",
  trakt_rating: "Trakt rating", trakt_votes: "Trakt votes", metacritic: "Metacritic", rotten_tomatoes: "Rotten Tomatoes",
  runtime: "Runtime (min)", popularity: "Popularity", original_language: "Original language",
  genre: "Genre", studio_id: "Studio (TMDB id)", studio: "Studio", collection_id: "Collection ID",
  director: "Director", cast: "Cast", in_approved_snapshot: "In approved snapshot", adult: "Adult",
  network: "Network", seasons_count: "Seasons", monitored_seasons_count: "Monitored seasons",
  requested_profile_id: "Requested profile",
};

const OP_LABELS: Record<string, string> = {
  eq: "is", ne: "is not", gt: ">", gte: "≥", lt: "<", lte: "≤",
  contains: "contains", not_contains: "does not contain",
  contains_any: "contains any of", contains_all: "contains all of",
  in_list: "is any of", is_true: "is true", is_false: "is false",
};

const MODE_OPTIONS: { id: Mode; label: string; desc: string }[] = [
  {
    id: "reset_all",
    label: "Reset all to baseline",
    desc: "Sets every non-excluded item to the baseline profile unless it matches an exception rule.",
  },
  {
    id: "only_from_baseline",
    label: "Exceptions only",
    desc: "Only changes items currently on the baseline profile that match an exception rule.",
  },
  {
    id: "only_to_baseline",
    label: "Reset non-matching",
    desc: "Only resets items not on the baseline profile when they do not match any exception rule.",
  },
];

interface ProfileOpt {
  id: number;
  name: string;
}

interface TagOpt {
  id: number;
  label: string;
}

interface DraftCondition {
  field: string;
  op: string;
  value: string;
}

interface DraftRule {
  localId: string;
  name: string;
  enabled: boolean;
  actionType: "apply_profile" | "keep_default";
  profileId: number | null;
  conditions: DraftCondition[];
}

interface PreviewItem {
  id: number;
  title: string;
  year: number | null;
  monitored: boolean;
  current_profile_id: number;
  current_profile_name: string;
  target_profile_id: number;
  target_profile_name: string;
  status: "change" | "kept_by_rule" | "unchanged" | "excluded";
  reason: string;
  matched_rule_name: string | null;
  tag_ids: number[];
}

interface PreviewResponse {
  service: Service;
  mode: Mode;
  baseline_profile_id: number;
  baseline_profile_name: string;
  profiles: ProfileOpt[];
  summary: {
    total: number;
    will_change: number;
    kept_by_rule: number;
    unchanged: number;
    excluded: number;
    by_target: { profile_id: number; profile_name: string; count: number }[];
  };
  items: PreviewItem[];
}

interface ApplyResponse {
  ok: boolean;
  service: Service;
  applied: number;
  skipped: number;
  failed: number;
  searched: number;
  search_errors: number;
  results: { id: number; title?: string; status: string; reason?: string; error?: string }[];
}

function opsFor(field: string, kind: Kind) {
  return FIELD_OPS[field] || (kind === "bool" ? ["is_true", "is_false"] : kind.startsWith("list_") ? LIST_OPS : NUM_CMP);
}

function makeId() {
  return Math.random().toString(36).slice(2, 10);
}

function parseConditionValue(field: string, kind: Kind, op: string, raw: string): unknown {
  if (op === "is_true" || op === "is_false") return undefined;
  if (op === "in_list" || op === "contains_any" || op === "contains_all") {
    const parts = raw.split(",").map((s) => s.trim()).filter(Boolean);
    if (kind === "int" || kind === "list_int") {
      return parts.map((p) => {
        const n = Number(p);
        if (!Number.isInteger(n)) throw new Error(`${FIELD_LABELS[field] || field} requires integer values`);
        return n;
      });
    }
    return parts;
  }
  if (kind === "int" || kind === "list_int") {
    const n = Number(raw.trim());
    if (!raw.trim() || !Number.isInteger(n)) {
      throw new Error(`${FIELD_LABELS[field] || field} requires an integer value`);
    }
    return n;
  }
  if (kind === "float") {
    const n = Number(raw.trim());
    if (!raw.trim() || !Number.isFinite(n)) {
      throw new Error(`${FIELD_LABELS[field] || field} requires a numeric value`);
    }
    return n;
  }
  const s = raw.trim();
  if (!s) throw new Error(`${FIELD_LABELS[field] || field} requires a value`);
  return s;
}

export function LibraryPage({
  initialService = "radarr",
  onServiceChange,
}: {
  initialService?: Service;
  onServiceChange?: (svc: Service) => void;
}) {
  const [service, setService] = useState<Service>(initialService);
  const [loadingMeta, setLoadingMeta] = useState(true);
  const [metaError, setMetaError] = useState<string | null>(null);
  const [profiles, setProfiles] = useState<ProfileOpt[]>([]);
  const [tags, setTags] = useState<TagOpt[]>([]);

  const [baselineId, setBaselineId] = useState<string>("");
  const [mode, setMode] = useState<Mode>("reset_all");
  const [skipUnmonitored, setSkipUnmonitored] = useState(false);
  const [skipProfileIds, setSkipProfileIds] = useState<number[]>([]);
  const [skipTagIds, setSkipTagIds] = useState<number[]>([]);
  const [rules, setRules] = useState<DraftRule[]>([]);

  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [previewFilter, setPreviewFilter] = useState<PreviewFilter>("change");
  const [previewQuery, setPreviewQuery] = useState("");
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());

  const [triggerSearch, setTriggerSearch] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [applying, setApplying] = useState(false);
  const [applyResult, setApplyResult] = useState<ApplyResponse | null>(null);

  const fieldsMap = service === "sonarr" ? SONARR_FIELDS : RADARR_FIELDS;
  const fieldKeys = useMemo(() => Object.keys(fieldsMap), [fieldsMap]);

  useEffect(() => {
    setService(initialService);
  }, [initialService]);

  useEffect(() => {
    let cancelled = false;
    setLoadingMeta(true);
    setMetaError(null);
    setPreview(null);
    setApplyResult(null);
    setSelectedIds(new Set());
    setSkipProfileIds([]);
    setSkipTagIds([]);
    setRules([]);

    Promise.all([
      api.profiles(service),
      api.libraryTags(service).catch(() => ({ tags: [] })),
    ])
      .then(([pResp, tResp]) => {
        if (cancelled) return;
        const pList: ProfileOpt[] = (pResp?.profiles || []).map((p: any) => ({
          id: Number(p.id),
          name: String(p.name),
        }));
        setProfiles(pList);
        setBaselineId(pList[0] ? String(pList[0].id) : "");
        setTags((tResp?.tags || []).map((t: any) => ({ id: Number(t.id), label: String(t.label) })));
      })
      .catch((e: any) => {
        if (cancelled) return;
        setMetaError(e?.message || `Failed to load ${service} profiles`);
        setProfiles([]);
        setTags([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingMeta(false);
      });

    return () => {
      cancelled = true;
    };
  }, [service]);

  const handleServiceChange = (next: string) => {
    const svc = next === "sonarr" ? "sonarr" : "radarr";
    if (svc === service) return;
    setService(svc);
    onServiceChange?.(svc);
  };

  const toggleNumber = (list: number[], id: number, setter: (v: number[]) => void) => {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  };

  const addRule = () => {
    const defaultField = service === "sonarr" ? "imdb_rating" : "rating";
    const defaultProfile = profiles.find((p) => String(p.id) !== baselineId)?.id ?? profiles[0]?.id ?? null;
    setRules((prev) => [
      ...prev,
      {
        localId: makeId(),
        name: `Exception ${prev.length + 1}`,
        enabled: true,
        actionType: "apply_profile",
        profileId: defaultProfile,
        conditions: [{ field: defaultField, op: "gte", value: "7.5" }],
      },
    ]);
  };

  const updateRule = (localId: string, patch: Partial<DraftRule>) => {
    setRules((prev) => prev.map((r) => (r.localId === localId ? { ...r, ...patch } : r)));
  };

  const removeRule = (localId: string) => {
    setRules((prev) => prev.filter((r) => r.localId !== localId));
  };

  const updateCondition = (localId: string, idx: number, patch: Partial<DraftCondition>) => {
    setRules((prev) =>
      prev.map((r) => {
        if (r.localId !== localId) return r;
        const conditions = r.conditions.map((c, i) => {
          if (i !== idx) return c;
          const next = { ...c, ...patch };
          if (patch.field) {
            const k = fieldsMap[patch.field] || "str";
            const allowedOps = opsFor(patch.field, k);
            if (!allowedOps.includes(next.op)) next.op = allowedOps[0];
          }
          return next;
        });
        return { ...r, conditions };
      }),
    );
  };

  const addCondition = (localId: string) => {
    const field = service === "sonarr" ? "year" : "year";
    setRules((prev) =>
      prev.map((r) =>
        r.localId === localId
          ? { ...r, conditions: [...r.conditions, { field, op: "gte", value: "2020" }] }
          : r,
      ),
    );
  };

  const removeCondition = (localId: string, idx: number) => {
    setRules((prev) =>
      prev.map((r) =>
        r.localId === localId
          ? { ...r, conditions: r.conditions.filter((_, i) => i !== idx) }
          : r,
      ),
    );
  };

  const buildPayloadRules = () => {
    return rules.map((r, idx) => {
      if (!r.name.trim()) throw new Error(`Exception rule #${idx + 1} needs a name`);
      if (r.conditions.length === 0) throw new Error(`Rule "${r.name}" needs at least one condition`);
      if (r.actionType === "apply_profile" && !r.profileId) {
        throw new Error(`Rule "${r.name}" needs a target profile`);
      }
      const conditions = r.conditions.map((c) => {
        const kind = fieldsMap[c.field] || "str";
        const val = parseConditionValue(c.field, kind, c.op, c.value);
        return val === undefined ? { field: c.field, op: c.op } : { field: c.field, op: c.op, value: val };
      });
      const profileName = profiles.find((p) => p.id === r.profileId)?.name;
      return {
        id: r.localId,
        name: r.name.trim(),
        service,
        enabled: r.enabled,
        priority: (idx + 1) * 10,
        conditions,
        action:
          r.actionType === "keep_default"
            ? { type: "keep_default" }
            : { type: "apply_profile", profile_id: r.profileId, profile_name: profileName },
      };
    });
  };

  const runPreview = async () => {
    const bid = Number(baselineId);
    if (!Number.isInteger(bid) || bid <= 0) {
      toast.error("Select a baseline quality profile first");
      return;
    }
    let payloadRules: unknown[];
    try {
      payloadRules = buildPayloadRules();
    } catch (e: any) {
      toast.error(e?.message || "Check your exception rules");
      return;
    }

    setPreviewing(true);
    setApplyResult(null);
    try {
      const resp: PreviewResponse = await api.libraryPreview({
        service,
        baseline_profile_id: bid,
        mode,
        exclusions: {
          skip_unmonitored: skipUnmonitored,
          skip_profile_ids: skipProfileIds,
          skip_tag_ids: skipTagIds,
        },
        rules: payloadRules,
      });
      setPreview(resp);
      setPreviewFilter(resp.summary.will_change > 0 ? "change" : "all");
      setSelectedIds(new Set(resp.items.filter((i) => i.status === "change").map((i) => i.id)));
      toast.success(`Scanned ${resp.summary.total} items — ${resp.summary.will_change} will change`);
    } catch (e: any) {
      toast.error(e?.message || "Preview failed");
    } finally {
      setPreviewing(false);
    }
  };

  const changeItems = useMemo(
    () => (preview?.items || []).filter((i) => i.status === "change"),
    [preview],
  );

  const selectedChanges = useMemo(
    () => changeItems.filter((i) => selectedIds.has(i.id)),
    [changeItems, selectedIds],
  );

  const visibleItems = useMemo(() => {
    if (!preview) return [];
    const q = previewQuery.trim().toLowerCase();
    return preview.items.filter((item) => {
      if (previewFilter !== "all" && item.status !== previewFilter) return false;
      if (q && !item.title.toLowerCase().includes(q) && !item.reason.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [preview, previewFilter, previewQuery]);

  const toggleItem = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const applyChanges = async () => {
    if (!preview || selectedChanges.length === 0) return;
    setApplying(true);
    try {
      const resp: ApplyResponse = await api.libraryApply({
        service: preview.service,
        trigger_search: triggerSearch,
        changes: selectedChanges.map((i) => ({
          id: i.id,
          expected_profile_id: i.current_profile_id,
          target_profile_id: i.target_profile_id,
        })),
      });
      setApplyResult(resp);
      setConfirmOpen(false);
      if (resp.failed > 0) {
        toast.warning(`Applied ${resp.applied}, skipped ${resp.skipped}, failed ${resp.failed}`);
      } else {
        toast.success(
          `Updated ${resp.applied} ${preview.service === "sonarr" ? "series" : "movies"}${
            resp.searched > 0 ? ` and triggered search for ${resp.searched}` : ""
          }`,
        );
      }
    } catch (e: any) {
      toast.error(e?.message || "Failed to apply changes");
    } finally {
      setApplying(false);
    }
  };

  const activeMode = MODE_OPTIONS.find((m) => m.id === mode) || MODE_OPTIONS[0];
  const itemNoun = service === "sonarr" ? "series" : "movies";
  const failedResults = (applyResult?.results || []).filter((r) => r.status === "failed");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.025em]">Library profile adjuster</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Run a one-time dry-run sweep across {service === "sonarr" ? "Sonarr" : "Radarr"} to reset quality profiles
            to a baseline unless an item matches your exception criteria. Root folders are never modified.
          </p>
        </div>
        <Tabs value={service} onValueChange={handleServiceChange}>
          <TabsList>
            <TabsTrigger value="radarr">Radarr movies</TabsTrigger>
            <TabsTrigger value="sonarr">Sonarr series</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>

      {loadingMeta ? (
        <div className="space-y-4">
          <Skeleton className="h-36 w-full rounded-xl" />
          <Skeleton className="h-44 w-full rounded-xl" />
        </div>
      ) : metaError ? (
        <Alert variant="destructive">
          <AlertTriangle className="size-4" />
          <AlertTitle>Unable to load {service === "sonarr" ? "Sonarr" : "Radarr"} library metadata</AlertTitle>
          <AlertDescription>{metaError}</AlertDescription>
        </Alert>
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle>Baseline & mode</CardTitle>
              <CardDescription>{activeMode.desc}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="lib-baseline">Baseline quality profile</Label>
                  <Select value={baselineId} onValueChange={setBaselineId}>
                    <SelectTrigger id="lib-baseline">
                      <SelectValue placeholder="Choose baseline profile" />
                    </SelectTrigger>
                    <SelectContent>
                      {profiles.map((p) => (
                        <SelectItem key={p.id} value={String(p.id)}>
                          {p.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Adjustment mode</Label>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
                    {MODE_OPTIONS.map((opt) => (
                      <Button
                        key={opt.id}
                        type="button"
                        size="sm"
                        variant={mode === opt.id ? "default" : "outline"}
                        className="justify-center text-xs"
                        onClick={() => setMode(opt.id)}
                      >
                        {opt.label}
                      </Button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="space-y-4 border-t pt-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <Label htmlFor="lib-skip-unmonitored" className="text-sm font-medium">
                      Skip unmonitored {itemNoun}
                    </Label>
                    <p className="text-xs text-muted-foreground">
                      Leave unmonitored items on their current quality profile.
                    </p>
                  </div>
                  <Switch
                    id="lib-skip-unmonitored"
                    checked={skipUnmonitored}
                    onCheckedChange={setSkipUnmonitored}
                  />
                </div>

                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Exclude current profiles</Label>
                  <div className="flex flex-wrap gap-1.5">
                    {profiles.map((p) => {
                      const active = skipProfileIds.includes(p.id);
                      return (
                        <button
                          key={p.id}
                          type="button"
                          onClick={() => toggleNumber(skipProfileIds, p.id, setSkipProfileIds)}
                          className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
                            active
                              ? "border-primary bg-primary text-primary-foreground"
                              : "border-border bg-background text-muted-foreground hover:bg-muted"
                          }`}
                        >
                          {p.name}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {tags.length > 0 && (
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Exclude tags</Label>
                    <div className="flex flex-wrap gap-1.5">
                      {tags.map((t) => {
                        const active = skipTagIds.includes(t.id);
                        return (
                          <button
                            key={t.id}
                            type="button"
                            onClick={() => toggleNumber(skipTagIds, t.id, setSkipTagIds)}
                            className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
                              active
                                ? "border-primary bg-primary text-primary-foreground"
                                : "border-border bg-background text-muted-foreground hover:bg-muted"
                            }`}
                          >
                            {t.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
              <div>
                <CardTitle>Exception rules</CardTitle>
                <CardDescription>
                  One-off criteria evaluated top-to-bottom for this run only. Saved Upgrade rules are not modified.
                </CardDescription>
              </div>
              <Button type="button" size="sm" variant="outline" onClick={addRule}>
                <Plus className="mr-1.5 size-4" />
                Add exception
              </Button>
            </CardHeader>
            <CardContent className="space-y-3">
              {rules.length === 0 ? (
                <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                  No exception rules added. In <strong>{activeMode.label}</strong> mode, every non-excluded item will
                  be evaluated against the baseline profile only.
                </p>
              ) : (
                rules.map((rule, rIdx) => (
                  <div key={rule.localId} className="space-y-3 rounded-lg border p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        #{rIdx + 1}
                      </Badge>
                      <Input
                        value={rule.name}
                        onChange={(e) => updateRule(rule.localId, { name: e.target.value })}
                        placeholder="Rule name"
                        className="h-8 max-w-xs"
                      />
                      <Select
                        value={rule.actionType}
                        onValueChange={(v) =>
                          updateRule(rule.localId, {
                            actionType: v === "keep_default" ? "keep_default" : "apply_profile",
                          })
                        }
                      >
                        <SelectTrigger className="h-8 w-44">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="apply_profile">Set profile</SelectItem>
                          <SelectItem value="keep_default">Keep current profile</SelectItem>
                        </SelectContent>
                      </Select>
                      {rule.actionType === "apply_profile" && (
                        <Select
                          value={rule.profileId ? String(rule.profileId) : ""}
                          onValueChange={(v) => updateRule(rule.localId, { profileId: Number(v) })}
                        >
                          <SelectTrigger className="h-8 w-48">
                            <SelectValue placeholder="Target profile" />
                          </SelectTrigger>
                          <SelectContent>
                            {profiles.map((p) => (
                              <SelectItem key={p.id} value={String(p.id)}>
                                {p.name}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      )}
                      <div className="ml-auto flex items-center gap-2">
                        <Switch
                          checked={rule.enabled}
                          onCheckedChange={(checked) => updateRule(rule.localId, { enabled: checked })}
                          aria-label={`Enable ${rule.name}`}
                        />
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          className="size-8 text-muted-foreground hover:text-destructive"
                          onClick={() => removeRule(rule.localId)}
                          aria-label={`Remove ${rule.name}`}
                        >
                          <Trash2 className="size-4" />
                        </Button>
                      </div>
                    </div>

                    <div className="space-y-2 pl-2">
                      {rule.conditions.map((cond, cIdx) => {
                        const kind = fieldsMap[cond.field] || "str";
                        const allowedOps = opsFor(cond.field, kind);
                        const needsValue = cond.op !== "is_true" && cond.op !== "is_false";
                        return (
                          <div key={cIdx} className="flex flex-wrap items-center gap-2">
                            <Select
                              value={cond.field}
                              onValueChange={(f) => updateCondition(rule.localId, cIdx, { field: f })}
                            >
                              <SelectTrigger className="h-8 w-48">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {fieldKeys.map((fk) => (
                                  <SelectItem key={fk} value={fk}>
                                    {FIELD_LABELS[fk] || fk}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <Select
                              value={cond.op}
                              onValueChange={(op) => updateCondition(rule.localId, cIdx, { op })}
                            >
                              <SelectTrigger className="h-8 w-40">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {allowedOps.map((op) => (
                                  <SelectItem key={op} value={op}>
                                    {OP_LABELS[op] || op}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            {needsValue && (
                              <Input
                                value={cond.value}
                                onChange={(e) => updateCondition(rule.localId, cIdx, { value: e.target.value })}
                                placeholder={
                                  cond.op === "in_list" || cond.op === "contains_any" || cond.op === "contains_all"
                                    ? "comma, separated, values"
                                    : "Value"
                                }
                                className="h-8 max-w-xs flex-1"
                              />
                            )}
                            {rule.conditions.length > 1 && (
                              <Button
                                type="button"
                                size="icon"
                                variant="ghost"
                                className="size-8 text-muted-foreground"
                                onClick={() => removeCondition(rule.localId, cIdx)}
                                aria-label="Remove condition"
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            )}
                          </div>
                        );
                      })}
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs text-muted-foreground"
                        onClick={() => addCondition(rule.localId)}
                      >
                        <Plus className="mr-1 size-3.5" />
                        Add condition (AND)
                      </Button>
                    </div>
                  </div>
                ))
              )}

              <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
                <Button type="button" onClick={runPreview} disabled={previewing || !baselineId}>
                  {previewing ? (
                    <Loader2 className="mr-1.5 size-4 animate-spin" />
                  ) : (
                    <FlaskConical className="mr-1.5 size-4" />
                  )}
                  Preview changes
                </Button>
              </div>
            </CardContent>
          </Card>

          {applyResult && (
            <Alert variant={applyResult.failed > 0 ? "destructive" : "default"}>
              {applyResult.failed > 0 ? (
                <AlertTriangle className="size-4" />
              ) : (
                <CheckCircle2 className="size-4 text-emerald-500" />
              )}
              <AlertTitle>Library adjustment complete</AlertTitle>
              <AlertDescription className="space-y-1">
                <p>
                  Applied: <strong>{applyResult.applied}</strong> · Skipped: <strong>{applyResult.skipped}</strong> ·
                  Failed: <strong>{applyResult.failed}</strong>
                  {applyResult.searched > 0 && (
                    <>
                      {" "}
                      · Search triggered: <strong>{applyResult.searched}</strong>
                    </>
                  )}
                  {applyResult.search_errors > 0 && (
                    <>
                      {" "}
                      · Search errors: <strong>{applyResult.search_errors}</strong>
                    </>
                  )}
                </p>
                {failedResults.length > 0 && (
                  <ul className="list-disc pl-5 text-xs">
                    {failedResults.slice(0, 10).map((f) => (
                      <li key={f.id}>
                        {f.title || `#${f.id}`}: {f.error}
                      </li>
                    ))}
                  </ul>
                )}
              </AlertDescription>
            </Alert>
          )}

          {preview && (
            <Card>
              <CardHeader className="space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <CardTitle>Preview results</CardTitle>
                    <CardDescription>
                      Review proposed changes below and uncheck any {itemNoun} you want to skip before applying.
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                      <Checkbox
                        checked={triggerSearch}
                        onCheckedChange={(v) => setTriggerSearch(v === true)}
                      />
                      Trigger search after update
                    </label>
                    <Button
                      type="button"
                      disabled={selectedChanges.length === 0 || applying}
                      onClick={() => setConfirmOpen(true)}
                    >
                      <Play className="mr-1.5 size-4" />
                      Apply {selectedChanges.length} {selectedChanges.length === 1 ? "change" : "changes"}
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
                  {[
                    { label: "Total scanned", val: preview.summary.total, cls: "" },
                    { label: "Will change", val: preview.summary.will_change, cls: "text-amber-600 dark:text-amber-400" },
                    { label: "Kept by rule", val: preview.summary.kept_by_rule, cls: "text-emerald-600 dark:text-emerald-400" },
                    { label: "Unchanged", val: preview.summary.unchanged, cls: "text-muted-foreground" },
                    { label: "Excluded", val: preview.summary.excluded, cls: "text-muted-foreground" },
                  ].map((s) => (
                    <div key={s.label} className="rounded-xl bg-muted/45 px-3 py-2.5 ring-1 ring-foreground/[0.04] dark:ring-white/[0.05]">
                      <div className="text-xs text-muted-foreground">{s.label}</div>
                      <div className={`text-xl font-semibold tracking-[-0.02em] tabular-nums ${s.cls}`}>{s.val}</div>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <Tabs value={previewFilter} onValueChange={(v) => setPreviewFilter(v as PreviewFilter)}>
                    <TabsList>
                      <TabsTrigger value="change">Changes ({preview.summary.will_change})</TabsTrigger>
                      <TabsTrigger value="kept_by_rule">Kept ({preview.summary.kept_by_rule})</TabsTrigger>
                      <TabsTrigger value="unchanged">Unchanged ({preview.summary.unchanged})</TabsTrigger>
                      <TabsTrigger value="excluded">Excluded ({preview.summary.excluded})</TabsTrigger>
                      <TabsTrigger value="all">All ({preview.summary.total})</TabsTrigger>
                    </TabsList>
                  </Tabs>
                  <div className="relative w-full sm:w-64">
                    <Search className="pointer-events-none absolute top-2.5 left-2.5 size-3.5 text-muted-foreground" />
                    <Input
                      value={previewQuery}
                      onChange={(e) => setPreviewQuery(e.target.value)}
                      placeholder="Filter by title or reason…"
                      className="h-8 pl-8 text-xs"
                    />
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                {changeItems.length > 0 && previewFilter === "change" && (
                  <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setSelectedIds(new Set(changeItems.map((i) => i.id)))}
                    >
                      Select all ({changeItems.length})
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setSelectedIds(new Set())}
                    >
                      Clear selection
                    </Button>
                  </div>
                )}

                <div className="overflow-x-auto rounded-lg border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10" />
                        <TableHead>Title</TableHead>
                        <TableHead>Profile change</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Reason</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {visibleItems.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                            No {itemNoun} match this filter.
                          </TableCell>
                        </TableRow>
                      ) : (
                        visibleItems.slice(0, 500).map((item) => (
                          <TableRow key={item.id}>
                            <TableCell>
                              {item.status === "change" && (
                                <Checkbox
                                  checked={selectedIds.has(item.id)}
                                  onCheckedChange={() => toggleItem(item.id)}
                                  aria-label={`Include ${item.title}`}
                                />
                              )}
                            </TableCell>
                            <TableCell className="font-medium">
                              {item.title}
                              {item.year ? (
                                <span className="ml-1.5 text-xs font-normal text-muted-foreground">({item.year})</span>
                              ) : null}
                            </TableCell>
                            <TableCell className="text-xs">
                              {item.status === "change" ? (
                                <span className="inline-flex items-center gap-1.5">
                                  <Badge variant="outline">{item.current_profile_name}</Badge>
                                  <ArrowRight className="size-3 text-muted-foreground" />
                                  <Badge variant="secondary">{item.target_profile_name}</Badge>
                                </span>
                              ) : (
                                <span className="text-muted-foreground">{item.current_profile_name}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  item.status === "change"
                                    ? "default"
                                    : item.status === "kept_by_rule"
                                      ? "secondary"
                                      : "outline"
                                }
                                className="text-[10px]"
                              >
                                {item.status === "change"
                                  ? "Change"
                                  : item.status === "kept_by_rule"
                                    ? "Kept"
                                    : item.status === "excluded"
                                      ? "Excluded"
                                      : "Unchanged"}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground">{item.reason}</TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>
                {visibleItems.length > 500 && (
                  <p className="mt-2 text-xs text-muted-foreground">
                    Showing first 500 of {visibleItems.length} rows. Use the filter box to narrow down.
                  </p>
                )}
              </CardContent>
            </Card>
          )}

          {preview && selectedChanges.length > 0 && (
            <div className="sticky bottom-4 z-10 flex flex-wrap items-center justify-between gap-3 rounded-2xl bg-card/85 px-4 py-3 shadow-[0_8px_30px_-8px_rgba(0,0,0,0.18)] ring-1 ring-foreground/10 backdrop-blur-lg dark:bg-card/80 dark:ring-white/10">
              <div className="text-sm font-medium tabular-nums">
                {selectedChanges.length} {selectedChanges.length === 1 ? "change" : "changes"} selected
                <span className="ml-2 text-xs font-normal text-muted-foreground">
                  Quality profile only · root folders untouched
                </span>
              </div>
              <div className="flex items-center gap-3">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox
                    checked={triggerSearch}
                    onCheckedChange={(v) => setTriggerSearch(v === true)}
                  />
                  Trigger search
                </label>
                <Button type="button" size="sm" onClick={() => setConfirmOpen(true)} disabled={applying}>
                  <Play className="mr-1.5 size-3.5" />
                  Apply {selectedChanges.length}
                </Button>
              </div>
            </div>
          )}

          <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Apply {selectedChanges.length} profile changes?</DialogTitle>
                <DialogDescription>
                  This updates quality profiles directly in{" "}
                  <strong>{preview?.service === "sonarr" ? "Sonarr" : "Radarr"}</strong>. Root folders and files on
                  disk are not touched.
                  {triggerSearch && (
                    <span className="mt-2 block text-foreground">
                      A search command will also be triggered for each updated item.
                    </span>
                  )}
                </DialogDescription>
              </DialogHeader>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setConfirmOpen(false)} disabled={applying}>
                  Cancel
                </Button>
                <Button type="button" onClick={applyChanges} disabled={applying}>
                  {applying && <Loader2 className="mr-1.5 size-4 animate-spin" />}
                  Confirm & apply
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </>
      )}
    </div>
  );
}
