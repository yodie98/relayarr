import { useEffect, useRef, useState } from "react";
import { Loader2, Plus, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SearchCombobox } from "@/components/SearchCombobox";
import { api, type SearchHit } from "@/api";

export type Kind = "int" | "float" | "str" | "bool" | "list_str" | "list_int";

export interface Cond {
  field: string;
  op: string;
  value: string | string[] | number[];
}

export interface ProfileOption {
  id: number;
  name: string;
}

export const RADARR_FIELDS: Record<string, Kind> = {
  tmdb_id: "int",
  imdb_id: "str",
  title: "str",
  year: "int",
  release_age_days: "int",
  is_current_year: "bool",
  rating: "float",
  votes: "int",
  imdb_rating: "float",
  imdb_votes: "int",
  trakt_rating: "float",
  trakt_votes: "int",
  metacritic: "float",
  rotten_tomatoes: "float",
  runtime: "int",
  popularity: "float",
  original_language: "str",
  genre: "list_str",
  studio_id: "list_int",
  studio: "list_str",
  collection_id: "int",
  director: "list_str",
  cast: "list_str",
  in_approved_snapshot: "bool",
  adult: "bool",
};

export const SONARR_FIELDS: Record<string, Kind> = {
  tvdb_id: "int",
  tvmaze_id: "int",
  tvrage_id: "int",
  imdb_id: "str",
  tmdb_id: "int",
  title: "str",
  year: "int",
  rating: "float",
  votes: "int",
  imdb_rating: "float",
  imdb_votes: "int",
  is_current_year: "bool",
  genre: "list_str",
  network: "str",
  seasons_count: "int",
  monitored_seasons_count: "int",
  requested_profile_id: "int",
};

// Exact per-field operators mirroring src/rules.rs schema_field() so the UI
// never offers an operator the backend rejects with HTTP 400.
const NUM_CMP = ["eq", "ne", "gt", "gte", "lt", "lte"];
const ID_OPS = ["eq", "ne", "in_list"];
const LIST_OPS = ["contains_any", "contains_all", "contains", "not_contains"];
export const FIELD_OPS: Record<string, string[]> = {
  tmdb_id: ID_OPS,
  tvdb_id: ID_OPS,
  tvmaze_id: ID_OPS,
  tvrage_id: ID_OPS,
  imdb_id: ID_OPS,
  collection_id: ID_OPS,
  requested_profile_id: ID_OPS,
  title: ["contains", "eq", "ne"],
  network: ["eq", "ne", "contains", "in_list"],
  original_language: ["eq", "ne", "in_list"],
  year: NUM_CMP,
  release_age_days: NUM_CMP,
  votes: NUM_CMP,
  imdb_votes: NUM_CMP,
  trakt_votes: NUM_CMP,
  runtime: NUM_CMP,
  seasons_count: NUM_CMP,
  monitored_seasons_count: NUM_CMP,
  rating: NUM_CMP,
  imdb_rating: NUM_CMP,
  trakt_rating: NUM_CMP,
  metacritic: NUM_CMP,
  rotten_tomatoes: NUM_CMP,
  popularity: NUM_CMP,
  genre: LIST_OPS,
  studio_id: LIST_OPS,
  studio: LIST_OPS,
  director: LIST_OPS,
  cast: LIST_OPS,
  in_approved_snapshot: ["is_true", "is_false"],
  adult: ["is_true", "is_false"],
  is_current_year: ["is_true", "is_false"],
};

export function opsForField(field: string, kind: Kind): string[] {
  return FIELD_OPS[field] || (kind === "bool" ? ["is_true", "is_false"] : kind.startsWith("list_") ? LIST_OPS : NUM_CMP);
}

export function defaultOpForField(field: string, kind: Kind): string {
  const ops = opsForField(field, kind);
  if (kind === "bool") return "is_true";
  if (kind === "list_str" || kind === "list_int") return "contains_any";
  if (field === "release_age_days") return "lte";
  if (ops.includes("gte")) return "gte";
  return ops[0];
}

export function isMultiOp(op: string): boolean {
  return op === "contains_any" || op === "contains_all" || op === "in_list";
}

export function defaultValueFor(op: string): Cond["value"] {
  if (isMultiOp(op)) return [];
  return "";
}

/** Preserve user-entered values when switching between compatible operators (e.g. contains <-> contains_any). */
export function convertConditionValue(
  kind: Kind,
  prevOp: string,
  nextOp: string,
  prevValue: Cond["value"],
): Cond["value"] {
  if (nextOp === "is_true" || nextOp === "is_false") return "";
  if (prevOp === "is_true" || prevOp === "is_false") return defaultValueFor(nextOp);

  const prevMulti = isMultiOp(prevOp);
  const nextMulti = isMultiOp(nextOp);
  const isNumeric = kind === "int" || kind === "list_int";

  if (prevMulti === nextMulti) return prevValue;

  if (!prevMulti && nextMulti) {
    const raw = Array.isArray(prevValue) ? prevValue.map(String).join(",") : String(prevValue ?? "");
    const parts = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (isNumeric) {
      return parts.map((p) => Number(p)).filter((n) => Number.isInteger(n));
    }
    return parts;
  }

  // multi -> single: keep the first item rather than wiping user input
  if (Array.isArray(prevValue)) {
    return prevValue.length > 0 ? String(prevValue[0]) : "";
  }
  return String(prevValue ?? "");
}

export const OP_LABELS: Record<string, string> = {
  eq: "is",
  ne: "is not",
  gt: ">",
  gte: "≥",
  lt: "<",
  lte: "≤",
  contains: "contains",
  not_contains: "does not contain",
  contains_any: "contains any of",
  contains_all: "contains all of",
  in_list: "is any of",
  is_true: "is true",
  is_false: "is false",
};

export const RADARR_GENRES = [
  "Action",
  "Adventure",
  "Animation",
  "Comedy",
  "Crime",
  "Documentary",
  "Drama",
  "Family",
  "Fantasy",
  "History",
  "Horror",
  "Music",
  "Mystery",
  "Romance",
  "Science Fiction",
  "TV Movie",
  "Thriller",
  "War",
  "Western",
];

export const SONARR_GENRES = [
  "Action",
  "Adventure",
  "Animation",
  "Anime",
  "Comedy",
  "Crime",
  "Documentary",
  "Drama",
  "Family",
  "Fantasy",
  "Food",
  "Game Show",
  "History",
  "Home and Garden",
  "Horror",
  "Indie",
  "Mini-Series",
  "Music",
  "Mystery",
  "News",
  "Reality",
  "Romance",
  "Sci-Fi",
  "Science Fiction",
  "Soap",
  "Sport",
  "Suspense",
  "Talk Show",
  "Thriller",
  "Travel",
  "War",
  "Western",
];

const LANGUAGES = [
  "English",
  "Japanese",
  "Korean",
  "Spanish",
  "French",
  "German",
  "Italian",
  "Chinese",
  "Cantonese",
  "Hindi",
  "Portuguese",
  "Russian",
  "Swedish",
  "Danish",
  "Norwegian",
  "Finnish",
  "Dutch",
  "Polish",
  "Turkish",
  "Thai",
  "Arabic",
  "Hebrew",
  "Czech",
  "Greek",
  "Hungarian",
  "Indonesian",
  "Romanian",
  "Ukrainian",
  "Vietnamese",
  "Persian",
  "Tagalog",
];

const NETWORKS = [
  "HBO",
  "Apple TV+",
  "Netflix",
  "FX",
  "AMC",
  "Amazon",
  "Prime Video",
  "Disney+",
  "Hulu",
  "Paramount+",
  "Peacock",
  "Showtime",
  "Starz",
  "Max",
  "BBC",
  "BBC One",
  "NBC",
  "CBS",
  "ABC",
  "FOX",
  "Adult Swim",
  "Crunchyroll",
  "Syfy",
];

export const FIELD_LABELS: Record<string, string> = {
  tmdb_id: "TMDB ID",
  tvdb_id: "TVDB ID",
  tvmaze_id: "TVmaze ID",
  tvrage_id: "TVRage ID",
  imdb_id: "IMDb ID",
  title: "Title",
  year: "Year",
  release_age_days: "Release age (days)",
  is_current_year: "Current year or newer",
  rating: "TMDB rating",
  votes: "TMDB votes",
  imdb_rating: "IMDb rating",
  imdb_votes: "IMDb votes",
  trakt_rating: "Trakt rating",
  trakt_votes: "Trakt votes",
  metacritic: "Metacritic",
  rotten_tomatoes: "Rotten Tomatoes",
  runtime: "Runtime (min)",
  popularity: "Popularity",
  original_language: "Original language",
  genre: "Genre",
  studio_id: "Studio (TMDB id)",
  studio: "Studio",
  collection_id: "Collection ID",
  director: "Director",
  cast: "Cast",
  in_approved_snapshot: "In approved snapshot (RADARR_POLICY_FILE)",
  adult: "Adult",
  network: "Network",
  seasons_count: "Seasons",
  monitored_seasons_count: "Monitored seasons",
  requested_profile_id: "Requested profile",
};

export function fieldLabel(f: string, service?: "radarr" | "sonarr"): string {
  if (service === "sonarr" && f === "imdb_rating") return "Rating";
  if (service === "sonarr" && f === "imdb_votes") return "Votes";
  return FIELD_LABELS[f] || f;
}

const NUMERIC_HINTS: Record<string, { placeholder: string; step: string }> = {
  rating: { placeholder: "e.g. 7.5 (0–10)", step: "0.1" },
  imdb_rating: { placeholder: "e.g. 7.5 (0–10)", step: "0.1" },
  trakt_rating: { placeholder: "e.g. 8.0 (0–10)", step: "0.1" },
  metacritic: { placeholder: "e.g. 70 (0–100)", step: "1" },
  rotten_tomatoes: { placeholder: "e.g. 80 (0–100)", step: "1" },
  votes: { placeholder: "e.g. 2000", step: "1" },
  imdb_votes: { placeholder: "e.g. 50000", step: "1" },
  trakt_votes: { placeholder: "e.g. 1000", step: "1" },
  year: { placeholder: "e.g. 2025", step: "1" },
  release_age_days: { placeholder: "e.g. 180 (days)", step: "1" },
  runtime: { placeholder: "e.g. 90 (minutes)", step: "1" },
  popularity: { placeholder: "e.g. 50", step: "any" },
  seasons_count: { placeholder: "e.g. 3", step: "1" },
  monitored_seasons_count: { placeholder: "e.g. 1", step: "1" },
  collection_id: { placeholder: "TMDB collection ID (e.g. 1241)", step: "1" },
  tvmaze_id: { placeholder: "TVmaze ID (e.g. 169)", step: "1" },
  tvrage_id: { placeholder: "TVRage ID", step: "1" },
  tmdb_id: { placeholder: "TMDB ID (e.g. 1396)", step: "1" },
};

export function parseConditionValue(
  field: string,
  service: "radarr" | "sonarr",
  kind: Kind,
  op: string,
  raw: Cond["value"],
): unknown {
  const label = fieldLabel(field, service);
  if (op === "is_true" || op === "is_false") return true;

  if (isMultiOp(op)) {
    const items = Array.isArray(raw)
      ? raw.map((x) => String(x).trim()).filter(Boolean)
      : String(raw ?? "")
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean);
    if (items.length === 0) {
      throw new Error(`${label}: add at least one value`);
    }
    if (kind === "int" || kind === "list_int") {
      return items.map((p) => {
        const n = Number(p);
        if (!Number.isInteger(n)) {
          throw new Error(`${label}: "${p}" must be a whole number`);
        }
        return n;
      });
    }
    return items;
  }

  const s = (Array.isArray(raw) ? String(raw[0] ?? "") : String(raw ?? "")).trim();
  if (!s) {
    throw new Error(`${label}: enter a value`);
  }
  if (kind === "int" || kind === "list_int") {
    const n = Number(s);
    if (!Number.isInteger(n)) {
      throw new Error(`${label}: enter a whole number`);
    }
    return n;
  }
  if (kind === "float") {
    const n = Number(s);
    if (!Number.isFinite(n)) {
      throw new Error(`${label}: enter a valid number`);
    }
    return n;
  }
  return s;
}

const NO_GROUP_FIELDS = new Set([
  "year",
  "tmdb_id",
  "tvdb_id",
  "tvmaze_id",
  "tvrage_id",
  "collection_id",
  "studio_id",
  "requested_profile_id",
]);

export function formatValue(v: unknown, field?: string, profiles?: ProfileOption[]): string {
  if (Array.isArray(v)) return v.map((item) => formatValue(item, field, profiles)).join(", ");
  if (typeof v === "number") {
    if (field === "requested_profile_id" && profiles?.length) {
      const hit = profiles.find((p) => p.id === v);
      if (hit) return hit.name;
    }
    return field && NO_GROUP_FIELDS.has(field) ? String(v) : v.toLocaleString("en-US");
  }
  if (typeof v === "boolean") return v ? "true" : "false";
  if (v === null || v === undefined) return "—";
  return String(v);
}

export function formatChipValue(v: unknown, field?: string, profiles?: ProfileOption[]): string {
  if (Array.isArray(v)) {
    const shown = v.slice(0, 3).map((item) => formatValue(item, field, profiles)).join(", ");
    return v.length > 3 ? `${shown} +${v.length - 3} more` : shown;
  }
  const s = formatValue(v, field, profiles);
  return s.length > 42 ? `${s.slice(0, 42)}…` : s;
}

export function conditionText(c: any, service?: "radarr" | "sonarr", profiles?: ProfileOption[]): string {
  const label = fieldLabel(c.field, service);
  if (c.op === "is_true") return `${label} is true`;
  if (c.op === "is_false") return `${label} is false`;
  return `${label} ${OP_LABELS[c.op] || c.op} ${formatValue(c.value !== undefined ? c.value : c.expected, c.field, profiles)}`;
}

export function chipText(c: any, service?: "radarr" | "sonarr", profiles?: ProfileOption[]): string {
  if (c.op === "is_true" || c.op === "is_false") return conditionText(c, service, profiles);
  return `${fieldLabel(c.field, service)} ${OP_LABELS[c.op] || c.op} ${formatChipValue(c.value, c.field, profiles)}`;
}

function asStringArray(v: Cond["value"]): string[] {
  return Array.isArray(v) ? v.map(String).filter(Boolean) : v ? [String(v)] : [];
}

function asNumberArray(v: Cond["value"]): number[] {
  if (Array.isArray(v)) return v.map((x) => Number(x)).filter((n) => Number.isInteger(n));
  if (typeof v === "string" && v.trim()) {
    return v
      .split(",")
      .map((x) => Number(x.trim()))
      .filter((n) => Number.isInteger(n));
  }
  return [];
}

/** Multi-select chip editor backed by async or static search (cast/director/studio/genre/ids/etc.). */
export function MultiSearchEditor({
  values,
  onChange,
  fetcher,
  staticOptions,
  staticHits,
  numericId,
  allowCustom,
  placeholder,
  searchPlaceholder,
}: {
  values: (string | number)[];
  onChange: (v: (string | number)[]) => void;
  fetcher?: (q: string) => Promise<SearchHit[]>;
  staticOptions?: string[];
  staticHits?: SearchHit[];
  numericId?: boolean;
  allowCustom?: boolean;
  placeholder: string;
  searchPlaceholder?: string;
}) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [options, setOptions] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const [labels, setLabels] = useState<Record<string, string>>({});
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reqSeq = useRef(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const canCustom = allowCustom ?? Boolean(fetcher);

  useEffect(() => {
    if (!staticHits) return;
    setLabels((prev) => {
      const next = { ...prev };
      for (const h of staticHits) next[String(h.id)] = h.name;
      return next;
    });
  }, [staticHits]);

  useEffect(() => {
    if (!open) return;
    if (staticHits) {
      setOptions(staticHits);
      setLoading(false);
      return;
    }
    if (staticOptions) {
      setOptions(staticOptions.map((n, i) => ({ id: i, name: n, detail: "" })));
      setLoading(false);
      return;
    }
    if (!fetcher) return;
    if (timer.current) clearTimeout(timer.current);
    const trimmed = input.trim();
    if (trimmed.length < 2) {
      reqSeq.current += 1;
      setOptions([]);
      setLoading(false);
      return;
    }
    const seq = ++reqSeq.current;
    setLoading(true);
    timer.current = setTimeout(async () => {
      try {
        const res = await fetcher(trimmed);
        if (seq === reqSeq.current) setOptions(res);
      } catch {
        if (seq === reqSeq.current) setOptions([]);
      } finally {
        if (seq === reqSeq.current) setLoading(false);
      }
    }, 220);
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [input, open, fetcher, staticOptions, staticHits]);

  function addString(raw: string) {
    const parts = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!parts.length) return;
    const next = [...values];
    for (const part of parts) {
      if (!next.some((v) => String(v).toLowerCase() === part.toLowerCase())) {
        next.push(part);
      }
    }
    onChange(next);
    setInput("");
    requestAnimationFrame(() => inputRef.current?.focus());
  }

  function addNumeric(id: number, label?: string) {
    if (!Number.isInteger(id)) return;
    if (label) {
      setLabels((prev) => ({ ...prev, [String(id)]: label }));
    }
    if (!values.some((v) => Number(v) === id)) {
      onChange([...values, id]);
    }
    setInput("");
    requestAnimationFrame(() => inputRef.current?.focus());
  }

  const trimmed = input.trim();
  const isDigits = /^\d+$/.test(trimmed);
  const available = options.filter((o) =>
    numericId
      ? !values.some((v) => Number(v) === o.id)
      : !values.some((v) => String(v).toLowerCase() === o.name.toLowerCase()),
  );
  const hasExactMatch = numericId
    ? isDigits && (options.some((o) => o.id === Number(trimmed)) || values.some((v) => Number(v) === Number(trimmed)))
    : options.some((o) => o.name.toLowerCase() === trimmed.toLowerCase()) ||
      values.some((v) => String(v).toLowerCase() === trimmed.toLowerCase());

  return (
    <span className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
      {values.map((v, idx) => {
        const key = String(v);
        const friendly = numericId ? labels[key] : undefined;
        const badgeText = friendly ? `${friendly} (#${key})` : numericId ? `#${key}` : key;
        return (
          <Badge key={`${key}-${idx}`} variant="secondary" className="max-w-full gap-1 pr-1">
            <span className="truncate">{badgeText}</span>
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={`Remove ${badgeText}`}
              onClick={() => onChange(values.filter((_, j) => j !== idx))}
            >
              <X />
            </Button>
          </Badge>
        );
      })}
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button type="button" variant="outline" size="sm">
            <Plus className="size-3.5" />
            {placeholder}
          </Button>
        </PopoverTrigger>
        <PopoverContent className="w-[min(22rem,calc(100vw-2rem))] p-0" align="start">
          <Command shouldFilter={!fetcher}>
            <CommandInput
              ref={inputRef}
              placeholder={searchPlaceholder || "Type to search…"}
              value={input}
              onValueChange={setInput}
            />
            <CommandList>
              {loading && (
                <div className="flex items-center gap-2 px-3 py-2 text-xs text-muted-foreground">
                  <Loader2 className="size-3.5 animate-spin" />
                  Searching…
                </div>
              )}
              <CommandEmpty>
                {loading
                  ? "Searching…"
                  : fetcher
                    ? trimmed.length < 2
                      ? "Type at least 2 characters to search."
                      : "No matching results."
                    : "No results."}
              </CommandEmpty>
              <CommandGroup>
                {available.map((o) => (
                  <CommandItem
                    key={`${o.id}-${o.name}`}
                    value={`${o.name} ${o.id}`}
                    onSelect={() => (numericId ? addNumeric(o.id, o.name) : addString(o.name))}
                  >
                    <span className="flex-1 truncate">{o.name}</span>
                    {numericId && (
                      <span className="font-mono text-[11px] text-muted-foreground">#{o.id}</span>
                    )}
                    {o.detail && (
                      <span className="max-w-36 truncate text-xs text-muted-foreground">{o.detail}</span>
                    )}
                  </CommandItem>
                ))}
                {numericId && canCustom && isDigits && !hasExactMatch && (
                  <CommandItem
                    value={`add-id-${trimmed}`}
                    onSelect={() => addNumeric(Number(trimmed))}
                  >
                    <Plus className="mr-1.5 size-3.5" />
                    <span>Add ID #{trimmed}</span>
                  </CommandItem>
                )}
                {!numericId && canCustom && trimmed.length >= (fetcher ? 2 : 1) && !hasExactMatch && (
                  <CommandItem value={`use-${trimmed}`} onSelect={() => addString(trimmed)}>
                    <Plus className="mr-1.5 size-3.5" />
                    <span>Add “{trimmed}” as typed</span>
                  </CommandItem>
                )}
              </CommandGroup>
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
    </span>
  );
}

/** Plain chips editor (IDs / typed lists) that commits on Enter, comma, Add click, or blur. */
export function ChipsInput({
  values,
  onChange,
  numeric,
  placeholder,
}: {
  values: (string | number)[];
  onChange: (v: (string | number)[]) => void;
  numeric?: boolean;
  placeholder: string;
}) {
  const [text, setText] = useState("");

  function commit(rawText: string) {
    const parts = rawText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!parts.length) {
      setText("");
      return;
    }
    const next = [...values];
    for (const t of parts) {
      if (numeric) {
        const n = Number(t);
        if (!Number.isInteger(n) || next.some((v) => Number(v) === n)) continue;
        next.push(n);
      } else {
        if (next.some((v) => String(v).toLowerCase() === t.toLowerCase())) continue;
        next.push(t);
      }
    }
    onChange(next);
    setText("");
  }

  return (
    <span className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
      {values.map((v, i) => (
        <Badge key={`${v}-${i}`} variant="secondary" className="gap-1 pr-1">
          {String(v)}
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label={`Remove ${v}`}
            onClick={() => onChange(values.filter((_, j) => j !== i))}
          >
            <X />
          </Button>
        </Badge>
      ))}
      <span className="flex items-center gap-1">
        <Input
          className="w-36"
          value={text}
          inputMode={numeric ? "numeric" : undefined}
          onChange={(e) => {
            const val = e.target.value;
            if (val.includes(",")) {
              commit(val);
            } else {
              setText(val);
            }
          }}
          onBlur={() => {
            if (text.trim()) commit(text);
          }}
          placeholder={placeholder}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              commit(text);
            }
          }}
        />
        <Button type="button" variant="outline" size="sm" onClick={() => commit(text)}>
          <Plus className="size-3.5" />
          Add
        </Button>
      </span>
    </span>
  );
}

/** Smart per-field / per-operator value input shared across Rules and Library Adjuster. */
export function ConditionValue({
  service,
  cond,
  profiles = [],
  onChange,
}: {
  service: "radarr" | "sonarr";
  cond: Cond;
  profiles?: ProfileOption[];
  onChange: (v: Cond["value"]) => void;
}) {
  const fields = service === "radarr" ? RADARR_FIELDS : SONARR_FIELDS;
  const kind = fields[cond.field];
  if (cond.op === "is_true" || cond.op === "is_false") return null;

  const multi = isMultiOp(cond.op);
  const genres = service === "sonarr" ? SONARR_GENRES : RADARR_GENRES;

  // --- Multi-value conditions (contains_any / contains_all / in_list) ---
  if (multi) {
    if (cond.field === "cast") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          fetcher={api.searchPerson}
          placeholder="Add actor"
          searchPlaceholder="Search actors…"
        />
      );
    }
    if (cond.field === "director") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          fetcher={api.searchPerson}
          placeholder="Add director"
          searchPlaceholder="Search directors…"
        />
      );
    }
    if (cond.field === "studio") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          fetcher={api.searchCompany}
          placeholder="Add studio"
          searchPlaceholder="Search studios…"
        />
      );
    }
    if (cond.field === "studio_id") {
      return (
        <MultiSearchEditor
          values={asNumberArray(cond.value)}
          onChange={(v) => onChange(v.map(Number))}
          fetcher={api.searchCompany}
          numericId
          placeholder="Add studio"
          searchPlaceholder="Search studio or enter TMDB company ID…"
        />
      );
    }
    if (cond.field === "genre") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          staticOptions={genres}
          allowCustom
          placeholder="Add genre"
          searchPlaceholder="Search or type genre…"
        />
      );
    }
    if (cond.field === "original_language") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          staticOptions={LANGUAGES}
          allowCustom
          placeholder="Add language"
          searchPlaceholder="Search language (e.g. English, Japanese)…"
        />
      );
    }
    if (cond.field === "network") {
      return (
        <MultiSearchEditor
          values={asStringArray(cond.value)}
          onChange={(v) => onChange(v.map(String))}
          staticOptions={NETWORKS}
          allowCustom
          placeholder="Add network"
          searchPlaceholder="Search or type network…"
        />
      );
    }
    if (cond.field === "tmdb_id" && service === "radarr") {
      return (
        <MultiSearchEditor
          values={asNumberArray(cond.value)}
          onChange={(v) => onChange(v.map(Number))}
          fetcher={api.searchMovie}
          numericId
          placeholder="Add movie"
          searchPlaceholder="Search movie or enter TMDB ID…"
        />
      );
    }
    if (cond.field === "tvdb_id" && service === "sonarr") {
      return (
        <MultiSearchEditor
          values={asNumberArray(cond.value)}
          onChange={(v) => onChange(v.map(Number))}
          fetcher={api.searchSeries}
          numericId
          placeholder="Add series"
          searchPlaceholder="Search series or enter TVDB ID…"
        />
      );
    }
    if (cond.field === "requested_profile_id" && profiles.length > 0) {
      return (
        <MultiSearchEditor
          values={asNumberArray(cond.value)}
          onChange={(v) => onChange(v.map(Number))}
          staticHits={profiles.map((p) => ({ id: p.id, name: p.name, detail: "" }))}
          numericId
          allowCustom
          placeholder="Add profile"
          searchPlaceholder="Pick quality profile…"
        />
      );
    }
    const numeric = kind === "int" || kind === "list_int";
    const chipPlaceholder =
      cond.field === "imdb_id"
        ? "e.g. tt1375666"
        : cond.field === "collection_id"
          ? "Collection ID"
          : numeric
            ? "Add ID"
            : "Add value";
    return (
      <ChipsInput
        values={numeric ? asNumberArray(cond.value) : asStringArray(cond.value)}
        onChange={(v) => onChange(numeric ? v.map(Number) : v.map(String))}
        numeric={numeric}
        placeholder={chipPlaceholder}
      />
    );
  }

  // --- Single-value conditions ---
  const single = Array.isArray(cond.value) ? String(cond.value[0] ?? "") : String(cond.value ?? "");

  if (cond.field === "cast") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchPerson}
        placeholder="Search actor…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "director") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchPerson}
        placeholder="Search director…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "studio") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchCompany}
        placeholder="Search studio…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "studio_id") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchCompany}
        numericId
        placeholder="Search studio or enter TMDB company ID…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "genre") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        staticOptions={genres}
        allowCustom
        placeholder="Pick a genre…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "original_language") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        staticOptions={LANGUAGES}
        allowCustom
        placeholder="Pick a language…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "network") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        staticOptions={NETWORKS}
        allowCustom
        placeholder="Pick or type network…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "title") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
        placeholder={service === "radarr" ? "Search movies…" : "Search series…"}
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "tmdb_id" && service === "radarr") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchMovie}
        numericId
        placeholder="Search movie or enter TMDB ID…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "tvdb_id" && service === "sonarr") {
    return (
      <SearchCombobox
        value={single}
        onChange={onChange}
        fetcher={api.searchSeries}
        numericId
        placeholder="Search series or enter TVDB ID…"
        className="w-full min-w-0 flex-1"
      />
    );
  }
  if (cond.field === "requested_profile_id" && profiles.length > 0) {
    const matched = profiles.find((p) => String(p.id) === single);
    return (
      <Select value={matched ? String(matched.id) : single} onValueChange={onChange}>
        <SelectTrigger className="w-full min-w-0 flex-1">
          <SelectValue placeholder="Select quality profile…" />
        </SelectTrigger>
        <SelectContent>
          {!matched && single && <SelectItem value={single}>Profile #{single}</SelectItem>}
          {profiles.map((p) => (
            <SelectItem key={p.id} value={String(p.id)}>
              {p.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    );
  }
  if (cond.field === "imdb_id") {
    return (
      <Input
        className="w-full min-w-0 flex-1"
        value={single}
        onChange={(e) => onChange(e.target.value)}
        placeholder="e.g. tt1375666"
      />
    );
  }

  const hint = NUMERIC_HINTS[cond.field];
  const isNumeric = kind === "int" || kind === "float" || kind === "list_int";
  return (
    <Input
      className="w-full min-w-0 flex-1"
      type={isNumeric ? "number" : "text"}
      step={hint?.step ?? (kind === "float" ? "any" : kind === "int" || kind === "list_int" ? "1" : undefined)}
      value={single}
      onChange={(e) => onChange(e.target.value)}
      placeholder={hint?.placeholder || (kind === "list_int" ? "TMDB numeric ID" : "Value")}
      inputMode={isNumeric ? "decimal" : undefined}
    />
  );
}
