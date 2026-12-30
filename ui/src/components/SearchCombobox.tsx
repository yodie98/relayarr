import { useEffect, useRef, useState } from "react";
import { Check, ChevronsUpDown, Loader2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import type { SearchHit } from "@/api";

interface Props {
  value: string;
  onChange: (val: string) => void;
  onSelectHit?: (hit: SearchHit) => void;
  fetcher?: (q: string) => Promise<SearchHit[]>;
  staticOptions?: string[];
  /** When true, picking a search hit stores its numeric id (as string) instead of its name. */
  numericId?: boolean;
  /** Optional display label when `numericId` is set or when showing a friendly name for `value`. */
  displayLabel?: string;
  /** Allow selecting the typed text verbatim when not present in options. Defaults to true when `fetcher` is provided. */
  allowCustom?: boolean;
  placeholder?: string;
  searchPlaceholder?: string;
  className?: string;
}

/** Async or static combobox: type to search, click to select canonical name or numeric ID. */
export function SearchCombobox({
  value,
  onChange,
  onSelectHit,
  fetcher,
  staticOptions,
  numericId,
  displayLabel,
  allowCustom,
  placeholder,
  searchPlaceholder,
  className,
}: Props) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [options, setOptions] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const [pickedLabel, setPickedLabel] = useState<string>("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reqSeq = useRef(0);

  const canCustom = allowCustom ?? Boolean(fetcher);

  useEffect(() => {
    if (!value) setPickedLabel("");
  }, [value]);

  useEffect(() => {
    if (!open) return;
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
  }, [input, open, fetcher, staticOptions]);

  const pick = (val: string, hit?: SearchHit, label?: string) => {
    onChange(val);
    if (label) setPickedLabel(label);
    else if (hit) setPickedLabel(numericId ? `${hit.name} (#${hit.id})` : hit.name);
    else setPickedLabel("");
    if (hit) onSelectHit?.(hit);
    setInput("");
    setOpen(false);
  };

  const trimmed = input.trim();
  const isDigits = /^\d+$/.test(trimmed);
  const hasExactName = options.some((o) => o.name.toLowerCase() === trimmed.toLowerCase());
  const hasExactId = isDigits && options.some((o) => String(o.id) === trimmed);

  const triggerText = displayLabel
    || (numericId && value && pickedLabel ? pickedLabel : "")
    || (numericId && value ? `#${value}` : value)
    || placeholder
    || "Select…";

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="outline"
          role="combobox"
          aria-expanded={open}
          className={cn("w-64 justify-between font-normal", !value && "text-muted-foreground", className)}
        >
          <span className="truncate">{triggerText}</span>
          <span className="flex items-center gap-1">
            {value && (
              <span
                role="button"
                tabIndex={-1}
                aria-label="Clear selection"
                className="rounded-full p-0.5 hover:bg-accent"
                onClick={(e) => {
                  e.stopPropagation();
                  onChange("");
                  setPickedLabel("");
                }}
              >
                <X className="size-3.5" />
              </span>
            )}
            <ChevronsUpDown className="h-4 w-4 shrink-0 opacity-50" />
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[min(22rem,calc(100vw-2rem))] p-0" align="start">
        <Command shouldFilter={!fetcher}>
          <CommandInput
            placeholder={searchPlaceholder || placeholder || "Type to search…"}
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
              {options.map((o) => {
                const targetVal = numericId ? String(o.id) : o.name;
                const selected = numericId
                  ? value === String(o.id)
                  : value.toLowerCase() === o.name.toLowerCase();
                return (
                  <CommandItem
                    key={`${o.id}-${o.name}`}
                    value={`${o.name} ${o.id}`}
                    onSelect={() => pick(targetVal, o)}
                  >
                    <Check className={cn("mr-2 h-4 w-4 shrink-0", selected ? "opacity-100" : "opacity-0")} />
                    <span className="flex-1 truncate">{o.name}</span>
                    {numericId && (
                      <span className="font-mono text-[11px] text-muted-foreground">#{o.id}</span>
                    )}
                    {o.detail && (
                      <span className="max-w-36 truncate text-xs text-muted-foreground">{o.detail}</span>
                    )}
                  </CommandItem>
                );
              })}
              {fetcher && isDigits && (numericId || onSelectHit) && !hasExactId && (
                <CommandItem
                  value={`id-${trimmed}`}
                  onSelect={() =>
                    pick(
                      numericId ? trimmed : `#${trimmed}`,
                      { id: Number(trimmed), name: `#${trimmed}`, detail: "" },
                      `#${trimmed}`,
                    )
                  }
                >
                  <span className="ml-6">Use ID #{trimmed}</span>
                </CommandItem>
              )}
              {!numericId && canCustom && trimmed.length >= (fetcher ? 2 : 1) && !(fetcher && isDigits && onSelectHit) && !hasExactName && (
                <CommandItem value={`use-${trimmed}`} onSelect={() => pick(trimmed)}>
                  <span className="ml-6">Use “{trimmed}” as typed</span>
                </CommandItem>
              )}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
