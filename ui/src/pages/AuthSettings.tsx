import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  Save,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { OIDC_PROVIDERS, resolveProvider } from "@/oidcProviders";
import { cn } from "@/lib/utils";
import { api } from "@/api";

export function AuthSettingsSection({ view, onSaved }: { view: any; onSaved: () => void }) {
  const admin = view?.admin || {};
  const envManaged: Record<string, string> = view?.env_managed || {};
  const oidcEnv = {
    issuer: envManaged["admin.oidc_issuer"],
    client_id: envManaged["admin.oidc_client_id"],
    audience: envManaged["admin.oidc_audience"],
    provider: envManaged["admin.oidc_provider"],
    auto_redirect: envManaged["admin.oidc_auto_redirect"],
    allowed_users: envManaged["admin.oidc_allowed_users"],
    allowed_groups: envManaged["admin.oidc_allowed_groups"],
  };
  const anyCoreOidcEnv = Boolean(oidcEnv.issuer || oidcEnv.client_id || oidcEnv.audience);
  const allOidcEnv = Boolean(
    oidcEnv.issuer && oidcEnv.client_id && oidcEnv.audience && oidcEnv.provider && oidcEnv.allowed_users && oidcEnv.allowed_groups
  );
  const pwEnvVar = envManaged["admin.password_hash"];
  const pwAuthEnvVar = envManaged["admin.password_disabled"];
  const appBase = String(view?.app?.effective_url || view?.app?.url || "").trim().replace(/\/+$/, "").replace(/\/mcp$/, "") || window.location.origin;
  const redirectUri = `${appBase}/admin/ui/`;

  const [provider, setProvider] = useState("generic");
  const [oidc, setOidc] = useState({ issuer: "", client_id: "", audience: "", allowed_users: "", allowed_groups: "" });
  const [savingOidc, setSavingOidc] = useState(false);
  const [savingAutoRedirect, setSavingAutoRedirect] = useState(false);
  const [savingPwToggle, setSavingPwToggle] = useState(false);
  const [copiedRedirect, setCopiedRedirect] = useState(false);
  const [disableOpen, setDisableOpen] = useState(false);
  const [disablePwOpen, setDisablePwOpen] = useState(false);

  const [pwOpen, setPwOpen] = useState(false);
  const [pw, setPw] = useState({ current: "", next: "", confirm: "" });
  const [savingPw, setSavingPw] = useState(false);

  useEffect(() => {
    setOidc({
      issuer: admin.oidc_issuer || "",
      client_id: admin.oidc_client_id || "",
      audience: admin.oidc_audience || "",
      allowed_users: admin.oidc_allowed_users || "",
      allowed_groups: admin.oidc_allowed_groups || "",
    });
    setProvider(resolveProvider(admin.oidc_provider || "", admin.oidc_issuer || "").id);
  }, [view]);

  const oidcEnabled = Boolean(admin.oidc_issuer && admin.oidc_client_id);
  const forwardAuthEnabled = Boolean(admin.forwardauth_enabled);
  const passwordDisabled = Boolean(admin.password_disabled);
  const oidcAutoRedirect = Boolean(admin.oidc_auto_redirect);
  const hasAlternativeInteractiveAuth = oidcEnabled || forwardAuthEnabled;
  const activeProvider = resolveProvider(provider, oidc.issuer);

  function pickProvider(id: string) {
    setProvider(id);
    const preset = OIDC_PROVIDERS.find((p) => p.id === id);
    if (preset?.issuer) {
      setOidc((prev) => ({
        ...prev,
        issuer: !prev.issuer || OIDC_PROVIDERS.some((p) => p.issuer === prev.issuer) ? preset.issuer : prev.issuer,
      }));
    }
  }

  async function copyRedirect() {
    try {
      await navigator.clipboard.writeText(redirectUri);
      setCopiedRedirect(true);
      toast.success("Redirect URI copied");
      setTimeout(() => setCopiedRedirect(false), 1600);
    } catch {
      toast.error("Copy failed");
    }
  }

  async function saveOidc(e?: React.FormEvent) {
    e?.preventDefault();
    setSavingOidc(true);
    try {
      const audience = oidc.audience.trim() || oidc.client_id.trim() || null;
      const adminPatch: Record<string, string | null> = {};
      if (!oidcEnv.issuer) adminPatch.oidc_issuer = oidc.issuer.trim() || null;
      if (!oidcEnv.client_id) adminPatch.oidc_client_id = oidc.client_id.trim() || null;
      if (!oidcEnv.audience) adminPatch.oidc_audience = audience;
      if (!oidcEnv.provider) adminPatch.oidc_provider = provider || null;
      if (!oidcEnv.allowed_users) adminPatch.oidc_allowed_users = oidc.allowed_users.trim() || null;
      if (!oidcEnv.allowed_groups) adminPatch.oidc_allowed_groups = oidc.allowed_groups.trim() || null;
      await api.saveSettings({ admin: adminPatch });
      toast.success("OIDC saved");
      onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSavingOidc(false);
    }
  }

  async function disableOidc() {
    setSavingOidc(true);
    try {
      const adminPatch: Record<string, null> = {};
      if (!oidcEnv.issuer) adminPatch.oidc_issuer = null;
      if (!oidcEnv.client_id) adminPatch.oidc_client_id = null;
      if (!oidcEnv.audience) adminPatch.oidc_audience = null;
      if (!oidcEnv.provider) adminPatch.oidc_provider = null;
      if (!oidcEnv.allowed_users) adminPatch.oidc_allowed_users = null;
      if (!oidcEnv.allowed_groups) adminPatch.oidc_allowed_groups = null;
      await api.saveSettings({ admin: adminPatch });
      setDisableOpen(false);
      toast.success("OIDC disabled");
      onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSavingOidc(false);
    }
  }

  async function toggleAutoRedirect(enabled: boolean) {
    setSavingAutoRedirect(true);
    try {
      await api.saveSettings({ admin: { oidc_auto_redirect: enabled } });
      toast.success(enabled ? "OIDC auto-redirect enabled" : "OIDC auto-redirect disabled");
      onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSavingAutoRedirect(false);
    }
  }

  async function setPasswordDisabled(disabled: boolean) {
    setSavingPwToggle(true);
    try {
      await api.saveSettings({ admin: { password_disabled: disabled } });
      setDisablePwOpen(false);
      toast.success(disabled ? "Local password sign-in disabled" : "Local password sign-in enabled");
      onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSavingPwToggle(false);
    }
  }

  async function submitPassword(e: React.FormEvent) {
    e.preventDefault();
    if (pw.next !== pw.confirm) {
      toast.error("Passwords do not match");
      return;
    }
    setSavingPw(true);
    try {
      await api.changePassword(pw.current, pw.next);
      setPw({ current: "", next: "", confirm: "" });
      setPwOpen(false);
      toast.success("Password updated");
      onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSavingPw(false);
    }
  }

  const pwMismatch = Boolean(pw.confirm && pw.next !== pw.confirm);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <CardTitle className="flex items-center gap-2">
                {activeProvider.icon ? (
                  <img
                    src={activeProvider.icon}
                    alt=""
                    className={cn("size-5 shrink-0", activeProvider.icon.endsWith(".svg") && "dark:invert")}
                  />
                ) : (
                  <ShieldCheck className="size-5 text-muted-foreground" />
                )}
                OIDC Single Sign-On
              </CardTitle>
              {oidcEnabled ? (
                <>
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success/10 px-2 py-0.5 text-[11px] font-medium text-success">
                    <span className="size-1.5 rounded-full bg-success" />
                    Enabled · {activeProvider.label}
                  </span>
                  {!admin.oidc_allowed_users && !admin.oidc_allowed_groups && (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] font-medium text-warning">
                      <AlertTriangle className="size-3" />
                      IdP-managed only
                    </span>
                  )}
                </>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                  <span className="size-1.5 rounded-full bg-muted-foreground/60" />
                  Disabled
                </span>
              )}
            </div>
            <CardDescription>PKCE public client sign-in with your identity provider.</CardDescription>
          </div>
          {oidcEnabled && !anyCoreOidcEnv && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-destructive hover:text-destructive"
              disabled={passwordDisabled && !forwardAuthEnabled}
              title={passwordDisabled && !forwardAuthEnabled ? "Re-enable local password sign-in before disabling OIDC" : undefined}
              onClick={() => setDisableOpen(true)}
            >
              <Trash2 className="size-3.5" /> Disable
            </Button>
          )}
        </CardHeader>

        <CardContent>
          <form onSubmit={saveOidc} className="flex flex-col gap-5">
            {/* Redirect URI copy bar */}
            <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium">Callback / Redirect URI</span>
                <span className="text-[11px] text-muted-foreground">Add to your OIDC client</span>
              </div>
              <div className="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5">
                <span className="min-w-0 flex-1 truncate font-mono text-xs">{redirectUri}</span>
                <Button type="button" variant="ghost" size="icon-xs" aria-label="Copy redirect URI" onClick={copyRedirect}>
                  {copiedRedirect ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                </Button>
              </div>
            </div>

            {/* Visual provider picker */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium">Identity provider</span>
                {oidcEnv.provider && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.provider}</Badge>}
              </div>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {OIDC_PROVIDERS.map((p) => {
                  const selected = provider === p.id;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      disabled={Boolean(oidcEnv.provider)}
                      onClick={() => pickProvider(p.id)}
                      className={cn(
                        "flex items-center gap-2.5 rounded-lg border px-3 py-2.5 text-left text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60",
                        selected
                          ? "border-primary bg-primary/5 text-foreground"
                          : "bg-card text-muted-foreground hover:bg-muted/40 hover:text-foreground"
                      )}
                    >
                      {p.icon ? (
                        <img
                          src={p.icon}
                          alt=""
                          className={cn("size-4 shrink-0", p.icon.endsWith(".svg") && "dark:invert")}
                        />
                      ) : (
                        <KeyRound className="size-4 shrink-0" />
                      )}
                      <span className="truncate">{p.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* OIDC endpoints */}
            <FieldGroup className="grid gap-4 md:grid-cols-2">
              <Field className="md:col-span-2">
                <FieldLabel htmlFor="oidc-issuer" className="flex flex-wrap items-center gap-2">
                  Issuer URL
                  {oidcEnv.issuer && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.issuer}</Badge>}
                </FieldLabel>
                <Input
                  id="oidc-issuer"
                  value={oidc.issuer}
                  disabled={Boolean(oidcEnv.issuer)}
                  onChange={(e) => setOidc({ ...oidc, issuer: e.target.value })}
                  placeholder={activeProvider.issuer || "https://auth.example.com"}
                  spellCheck={false}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="oidc-client" className="flex flex-wrap items-center gap-2">
                  Client ID
                  {oidcEnv.client_id && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.client_id}</Badge>}
                </FieldLabel>
                <Input
                  id="oidc-client"
                  value={oidc.client_id}
                  disabled={Boolean(oidcEnv.client_id)}
                  onChange={(e) => {
                    const nextCid = e.target.value;
                    setOidc((prev) => ({
                      ...prev,
                      client_id: nextCid,
                      audience: !prev.audience || prev.audience === prev.client_id ? nextCid : prev.audience,
                    }));
                  }}
                  placeholder="Client ID"
                  className="font-mono text-xs"
                  spellCheck={false}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="oidc-audience" className="flex flex-wrap items-center gap-2">
                  Audience
                  {oidcEnv.audience && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.audience}</Badge>}
                </FieldLabel>
                <Input
                  id="oidc-audience"
                  value={oidc.audience}
                  disabled={Boolean(oidcEnv.audience)}
                  onChange={(e) => setOidc({ ...oidc, audience: e.target.value })}
                  placeholder={oidc.client_id || "Defaults to Client ID"}
                  className="font-mono text-xs"
                  spellCheck={false}
                />
                <FieldDescription>Usually identical to Client ID.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="oidc-allowed-users" className="flex flex-wrap items-center gap-2">
                  Allowed users
                  {oidcEnv.allowed_users && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.allowed_users}</Badge>}
                </FieldLabel>
                <Input
                  id="oidc-allowed-users"
                  value={oidc.allowed_users}
                  disabled={Boolean(oidcEnv.allowed_users)}
                  onChange={(e) => setOidc({ ...oidc, allowed_users: e.target.value })}
                  placeholder="you@example.com, sub-id"
                  className="font-mono text-xs"
                  spellCheck={false}
                />
                <FieldDescription>Comma-separated emails, usernames, or subject IDs.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="oidc-allowed-groups" className="flex flex-wrap items-center gap-2">
                  Allowed groups
                  {oidcEnv.allowed_groups && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {oidcEnv.allowed_groups}</Badge>}
                </FieldLabel>
                <Input
                  id="oidc-allowed-groups"
                  value={oidc.allowed_groups}
                  disabled={Boolean(oidcEnv.allowed_groups)}
                  onChange={(e) => setOidc({ ...oidc, allowed_groups: e.target.value })}
                  placeholder="admins, homelab-admin"
                  className="font-mono text-xs"
                  spellCheck={false}
                />
                <FieldDescription>Comma-separated values matched against the token's groups/roles claim.</FieldDescription>
              </Field>
            </FieldGroup>

            {!oidc.allowed_users.trim() && !oidc.allowed_groups.trim() && (oidcEnabled || oidc.issuer.trim() || ["google", "microsoft", "okta", "auth0"].includes(provider)) && (
              <Alert className="border-warning/40 bg-warning/10">
                <AlertTriangle className="size-4 text-warning" />
                <AlertDescription className="text-xs">
                  <strong>OIDC access is controlled by the IdP client only; Relayarr has no allowlist.</strong>{" "}
                  Any user allowed by your issuer for this client can sign in as admin. For shared or public IdPs
                  (Google, Microsoft, Auth0, Okta), always set Allowed users or Allowed groups.
                </AlertDescription>
              </Alert>
            )}

            <div className="flex items-center gap-2">
              <Button type="submit" size="sm" disabled={savingOidc || allOidcEnv}>
                {savingOidc ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />}
                Save OIDC
              </Button>
            </div>
          </form>

          <div className="mt-5 flex items-center justify-between gap-4 rounded-lg border bg-muted/20 px-4 py-3">
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium">Auto-redirect to provider</span>
                {oidcEnv.auto_redirect && (
                  <Badge variant="secondary" className="font-mono text-[10px]">
                    Managed by {oidcEnv.auto_redirect}
                  </Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground">
                Send unauthenticated visitors straight to {activeProvider.label} when sign-in is required.
                Append <code className="font-mono">?local=1</code> to reach the local password form when enabled.
              </p>
            </div>
            <Switch
              aria-label="Auto-redirect to OIDC provider"
              checked={oidcAutoRedirect}
              disabled={!oidcEnabled || savingAutoRedirect || Boolean(oidcEnv.auto_redirect)}
              onCheckedChange={toggleAutoRedirect}
            />
          </div>
        </CardContent>
      </Card>

      {/* Local admin password card */}
      <Card>
        <CardContent className="flex flex-col gap-4 py-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <span className="flex size-10 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-muted-foreground">
                <Lock className="size-4" />
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-sm">Local admin password</span>
                  {admin.password_set && !passwordDisabled ? (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success/10 px-2 py-0.5 text-[11px] font-medium text-success">
                      <span className="size-1.5 rounded-full bg-success" />
                      Enabled
                    </span>
                  ) : admin.password_set && passwordDisabled ? (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] font-medium text-warning">
                      <span className="size-1.5 rounded-full bg-warning" />
                      Disabled
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 rounded-full border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                      <span className="size-1.5 rounded-full bg-muted-foreground/60" />
                      Not set
                    </span>
                  )}
                  {pwEnvVar && <Badge variant="secondary" className="font-mono text-[10px]">Managed by {pwEnvVar}</Badge>}
                  {pwAuthEnvVar && <Badge variant="secondary" className="font-mono text-[10px]">Override: {pwAuthEnvVar}</Badge>}
                </div>
                <p className="text-xs text-muted-foreground">
                  {pwEnvVar
                    ? `Managed by ${pwEnvVar}. Update the environment variable to change it.`
                    : passwordDisabled
                      ? "Password sign-in is disabled (stored password hash is preserved). Set RELAYARR_ADMIN_PASSWORD_AUTH=true to re-enable if locked out."
                      : admin.password_set
                        ? "Fallback login alongside OIDC. Changing signs out other sessions."
                        : "No local password yet. Any signed-in full admin can set the first one."}
                </p>
              </div>
            </div>
            <Button type="button" variant="outline" size="sm" disabled={Boolean(pwEnvVar)} onClick={() => setPwOpen(true)}>
              <KeyRound className="size-3.5" /> {admin.password_set ? "Change password" : "Set password"}
            </Button>
          </div>

          {admin.password_set && (
            <div className="flex items-center justify-between gap-4 rounded-lg border bg-muted/20 px-4 py-3">
              <div className="space-y-0.5">
                <span className="text-sm font-medium">Allow password sign-in</span>
                <p className="text-xs text-muted-foreground">
                  {hasAlternativeInteractiveAuth
                    ? "Turn off to require OIDC / SSO only. Recovery: set RELAYARR_ADMIN_PASSWORD_AUTH=true in Compose/env."
                    : "Configure OIDC or forward-auth before disabling local password sign-in."}
                </p>
              </div>
              <Switch
                aria-label="Allow password sign-in"
                checked={!passwordDisabled}
                disabled={savingPwToggle || Boolean(pwAuthEnvVar) || (!passwordDisabled && !hasAlternativeInteractiveAuth)}
                onCheckedChange={(checked) => {
                  if (!checked) setDisablePwOpen(true);
                  else void setPasswordDisabled(false);
                }}
              />
            </div>
          )}
        </CardContent>
      </Card>

      {/* Change password modal */}
      <Dialog open={pwOpen} onOpenChange={setPwOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>{admin.password_set ? "Change admin password" : "Set admin password"}</DialogTitle>
            <DialogDescription>
              {admin.password_set
                ? "Applies immediately and signs out other sessions."
                : "No local password is set, so the current password is not checked. Applies immediately."}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={submitPassword} className="flex flex-col gap-3">
            {admin.password_set && (
              <Field>
                <FieldLabel htmlFor="pw-current">Current password</FieldLabel>
                <Input
                  id="pw-current"
                  type="password"
                  autoComplete="current-password"
                  value={pw.current}
                  onChange={(e) => setPw({ ...pw, current: e.target.value })}
                  required
                />
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="pw-next">New password</FieldLabel>
              <Input
                id="pw-next"
                type="password"
                autoComplete="new-password"
                value={pw.next}
                onChange={(e) => setPw({ ...pw, next: e.target.value })}
                required
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="pw-confirm">Confirm new password</FieldLabel>
              <Input
                id="pw-confirm"
                type="password"
                autoComplete="new-password"
                value={pw.confirm}
                onChange={(e) => setPw({ ...pw, confirm: e.target.value })}
                required
              />
              {pwMismatch && <p className="text-xs text-destructive">Passwords do not match.</p>}
            </Field>
            <DialogFooter className="pt-1">
              <Button type="button" variant="outline" size="sm" onClick={() => setPwOpen(false)}>Cancel</Button>
              <Button type="submit" size="sm" disabled={savingPw || !pw.next || pwMismatch}>
                {savingPw && <Loader2 className="size-3.5 animate-spin" />} {admin.password_set ? "Update password" : "Set password"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Disable password login confirmation */}
      <Dialog open={disablePwOpen} onOpenChange={setDisablePwOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Disable local password sign-in?</DialogTitle>
            <DialogDescription>
              Local password login will be rejected immediately; sign-in will require OIDC or forward-auth.
              Your stored password hash is kept on disk so you can recover at any time by adding{" "}
              <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs text-foreground">
                RELAYARR_ADMIN_PASSWORD_AUTH=true
              </code>{" "}
              to your environment or Compose file (which also pauses OIDC auto-redirect).
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDisablePwOpen(false)}>Cancel</Button>
            <Button type="button" variant="destructive" size="sm" disabled={savingPwToggle} onClick={() => setPasswordDisabled(true)}>
              {savingPwToggle && <Loader2 className="size-3.5 animate-spin" />} Disable password sign-in
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Disable OIDC confirmation */}
      <Dialog open={disableOpen} onOpenChange={setDisableOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>Disable OIDC sign-in?</DialogTitle>
            <DialogDescription>
              {admin.password_set
                ? "OIDC settings will be cleared immediately. Local password sign-in remains active."
                : "Warning: no local password is set. Set a local password first so you don't lock yourself out."}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDisableOpen(false)}>Cancel</Button>
            <Button type="button" variant="destructive" size="sm" disabled={savingOidc} onClick={disableOidc}>
              {savingOidc && <Loader2 className="size-3.5 animate-spin" />} Disable OIDC
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
