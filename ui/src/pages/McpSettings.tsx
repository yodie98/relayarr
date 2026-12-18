import { useEffect, useState } from "react";
import { Check, Copy, Eye, KeyRound, Loader2, PlugZap, Shield } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { api } from "@/api";

function utcDateStamp(): string {
  return new Date().toISOString().slice(0, 10);
}

function sanitizeSegment(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function buildReadOnlyKeyName(harness: string, host: string, date: string): string {
  const h = sanitizeSegment(harness);
  const m = sanitizeSegment(host);
  if (!h || !m) return "";
  const suffix = `-${date}`;
  const maxHost = Math.max(1, 60 - h.length - 1 - suffix.length);
  return `${h}-${m.slice(0, maxHost)}${suffix}`;
}

function buildFullAccessPrompt(url: string, keyId: string, key: string): string {
  return `Connect to my Relayarr gateway and use it as your admin interface.

Server URL, path /mcp, same host and port as the admin UI. MCP is turned on under Settings → Admin → MCP.
URL: ${url}

Bootstrap key id: ${keyId}
Bootstrap key: ${key}
Access: full

Send the key as \`Authorization: Bearer <key>\` on every request. It is a Relayarr API key, not an OAuth login. In OpenCode set "oauth": false and that header. Other MCP clients use the same header.

Do this yourself. Do not ask me to paste a key, and do not print either key in the chat.

1. Save this URL and bootstrap key in your MCP client config and connect.
2. Call relayarr_status and relayarr_setup_check. Tell me the result and how many tools you see.
3. Create a replacement key with relayarr_api_key_create, access "full", name "{harness}-{hostname}-{YYYY-MM-DD}". Harness is your client in lowercase (opencode, cursor, claude, codex). Hostname is this machine, lowercase, cut so the full name is at most 60 characters. Date is today in UTC. Example: opencode-herdr-2026-12-16. If that name exists, use -2, then -3.
4. Write the new key over the bootstrap key in your MCP client config. Reconnect and call relayarr_status with the new key.
5. When that call succeeds, revoke the bootstrap key with relayarr_api_key_revoke and the bootstrap key id above.
6. If you cannot write or reload your client config, leave the bootstrap key in place and show the new key once so I can save it. Revoke the bootstrap key only after a later status call succeeds with the new key.

Then do the Relayarr work I ask for. You can inspect status, setup, the audit log, settings, profiles, and the Radarr and Sonarr libraries. You can change settings (they apply live), create, update, replace, and delete rules, preview rules, change the admin password, and send test notifications. Ask me before a password change, a rule delete, or a gateway restart.`;
}

function buildReadOnlyPrompt(url: string, keyName: string, key: string): string {
  return `Connect to my Relayarr gateway and use it as your admin interface.

Server URL, path /mcp, same host and port as the admin UI. MCP is turned on under Settings → Admin → MCP.
URL: ${url}

Key name: ${keyName}
Key: ${key}
Access: read

Send the key as \`Authorization: Bearer <key>\` on every request. It is a Relayarr API key, not an OAuth login. In OpenCode set "oauth": false and that header. Other MCP clients use the same header.

Save this URL and key in your MCP client config and connect. Call relayarr_status and relayarr_setup_check. Tell me the result and how many tools you see.

This key is read-only. Do not create, roll, or revoke keys.

You can inspect status, setup, the audit log, settings, profiles, and the Radarr and Sonarr libraries. You cannot change settings, rules, or the admin password.`;
}

export function McpSettingsSection({ view, onSaved }: { view: any; onSaved?: () => void }) {
  const appBase =
    String(view?.app?.effective_url || view?.app?.url || "")
      .trim()
      .replace(/\/+$/, "")
      .replace(/\/mcp$/, "") || window.location.origin;
  const mcpEndpoint = `${appBase}/mcp`;

  const [mcpEnabled, setMcpEnabled] = useState(!!view?.mcp?.enabled);
  const [busy, setBusy] = useState("");
  const [copiedId, setCopiedId] = useState("");
  const [access, setAccess] = useState<"full" | "read">("full");
  const [harness, setHarness] = useState("");
  const [host, setHost] = useState("");
  const [connection, setConnection] = useState<{
    id: string;
    name: string;
    access: "full" | "read";
    fingerprint: string;
    prompt: string;
  } | null>(null);

  useEffect(() => {
    setMcpEnabled(!!view?.mcp?.enabled);
  }, [view?.mcp?.enabled]);

  function flashCopy(id: string) {
    setCopiedId(id);
    setTimeout(() => setCopiedId((c) => (c === id ? "" : c)), 1600);
  }

  async function copyText(text: string, msg: string, id: string) {
    try {
      await navigator.clipboard.writeText(text);
      flashCopy(id);
      toast.success(msg);
    } catch {
      toast.error("Copy failed — select and copy manually");
    }
  }

  async function setMcp(next: boolean) {
    setBusy("mcp");
    try {
      await api.saveSettings({ mcp: { enabled: next } });
      setMcpEnabled(next);
      toast.success(next ? "MCP server enabled" : "MCP server disabled");
      onSaved?.();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  const today = utcDateStamp();
  const computedName =
    access === "full"
      ? `bootstrap-${today}`
      : buildReadOnlyKeyName(harness, host, today);
  const canCreate = mcpEnabled && busy === "" && (access === "full" || computedName.length > 0);

  async function createConnection(e: React.FormEvent) {
    e.preventDefault();
    if (!mcpEnabled) {
      toast.error("Turn MCP on first");
      return;
    }
    if (access === "read" && !computedName) {
      toast.error("Enter both harness and host");
      return;
    }
    setBusy("create");
    try {
      const r = await api.createApiKey({ name: computedName, access, mcp: true });
      const prompt =
        access === "full"
          ? buildFullAccessPrompt(mcpEndpoint, r.id, r.key)
          : buildReadOnlyPrompt(mcpEndpoint, r.name, r.key);
      setConnection({
        id: r.id,
        name: r.name,
        access,
        fingerprint: r.fingerprint || "",
        prompt,
      });
      try {
        await navigator.clipboard.writeText(prompt);
        flashCopy("prompt");
        toast.success("Connection created and client prompt copied");
      } catch {
        toast.success("Connection created — copy the prompt below");
      }
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2">
              <PlugZap className="size-4" /> MCP server
            </CardTitle>
            <CardDescription>
              Served at <span className="font-mono">/mcp</span> on the same host and port as this admin UI. Turning MCP off closes <span className="font-mono">/mcp</span> and blocks new connections without revoking existing keys; revoke keys on the API tab.
            </CardDescription>
          </div>
          <Switch
            checked={mcpEnabled}
            disabled={busy === "mcp"}
            onCheckedChange={(v) => void setMcp(v)}
            aria-label="Enable MCP server"
          />
        </CardHeader>
        <CardContent>
          <Field>
            <FieldLabel htmlFor="mcp-server-url">Server URL</FieldLabel>
            <div className="flex gap-2">
              <Input id="mcp-server-url" readOnly value={mcpEndpoint} className="font-mono text-xs" />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void copyText(mcpEndpoint, "MCP server URL copied", "url")}
              >
                {copiedId === "url" ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                Copy
              </Button>
            </div>
            <FieldDescription>
              Clients authenticate with <code className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]">Authorization: Bearer &lt;key&gt;</code> using any key on the API tab.
            </FieldDescription>
          </Field>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>New connection</CardTitle>
          <CardDescription>
            Creates an API key and prepares the client setup prompt. Keys created here also appear on the API tab.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {!mcpEnabled && (
            <Alert>
              <PlugZap className="size-4" />
              <AlertTitle>MCP is off</AlertTitle>
              <AlertDescription>Turn MCP on first to create a new connection.</AlertDescription>
            </Alert>
          )}

          <form onSubmit={createConnection} className="flex flex-col gap-4">
            <Field>
              <FieldLabel>Access</FieldLabel>
              <div className="grid gap-2 sm:grid-cols-2">
                {[
                  {
                    id: "full" as const,
                    title: "Full access",
                    desc: `Mints bootstrap-${today}; the agent replaces and revokes it automatically`,
                    icon: Shield,
                  },
                  {
                    id: "read" as const,
                    title: "Read-only",
                    desc: "Inspect status, setup, audit logs, settings, and libraries only",
                    icon: Eye,
                  },
                ].map((opt) => {
                  const Icon = opt.icon;
                  const active = access === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setAccess(opt.id)}
                      className={cn(
                        "flex items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                        active ? "border-primary bg-primary/5" : "hover:bg-muted/40"
                      )}
                    >
                      <Icon className={cn("mt-0.5 size-4 shrink-0", active ? "text-primary" : "text-muted-foreground")} />
                      <div className="min-w-0">
                        <div className="text-sm font-medium">{opt.title}</div>
                        <div className="text-xs text-muted-foreground">{opt.desc}</div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </Field>

            {access === "read" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="mcp-harness">Harness</FieldLabel>
                  <Input
                    id="mcp-harness"
                    value={harness}
                    onChange={(e) => setHarness(e.target.value)}
                    placeholder="opencode, cursor, claude, codex"
                    disabled={!mcpEnabled}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="mcp-host">Host</FieldLabel>
                  <Input
                    id="mcp-host"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    placeholder="herdr"
                    disabled={!mcpEnabled}
                    required
                  />
                </Field>
                {computedName && (
                  <p className="text-xs text-muted-foreground sm:col-span-2">
                    Key name: <span className="font-mono text-foreground">{computedName}</span>
                  </p>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3">
              <Button type="submit" disabled={!canCreate}>
                {busy === "create" ? <Loader2 className="size-4 animate-spin" /> : <KeyRound className="size-4" />}
                New connection
              </Button>
              {!mcpEnabled && (
                <span className="text-xs text-muted-foreground">Turn MCP on first.</span>
              )}
            </div>
          </form>

          {connection && (
            <Alert className="border-primary/40 bg-primary/5">
              <KeyRound className="size-4" />
              <AlertTitle className="flex flex-wrap items-center gap-2">
                <span>Client prompt ready</span>
                <Badge variant="secondary">{connection.name}</Badge>
                {connection.fingerprint && (
                  <span className="font-mono text-xs text-muted-foreground">••••{connection.fingerprint}</span>
                )}
              </AlertTitle>
              <AlertDescription className="mt-2 flex flex-col gap-2">
                <p className="text-xs text-muted-foreground">
                  Paste this prompt into your MCP client. The key is shown once here and cannot be retrieved later.
                </p>
                <Textarea
                  readOnly
                  value={connection.prompt}
                  className="min-h-48 bg-background font-mono text-xs"
                />
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void copyText(connection.prompt, "Client prompt copied", "prompt")}
                  >
                    {copiedId === "prompt" ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                    Copy prompt
                  </Button>
                  <Button type="button" variant="ghost" size="sm" onClick={() => setConnection(null)}>
                    Done
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
