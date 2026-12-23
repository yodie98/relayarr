import { useEffect, useState } from "react";
import { KeyRound, Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldSeparator } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import type { SessionInfo } from "@/api";
import { api } from "@/api";
import { RelayarrLogo } from "@/components/RelayarrLogo";
import { startOidcLogin } from "@/oidc";
import { resolveProvider } from "@/oidcProviders";
import { cn } from "@/lib/utils";

const AUTO_REDIRECT_KEY = "relayarr_oidc_auto_attempted";

// Layout follows the shadcn login-03 block (muted background, centered card,
// Field components); auth actions are Relayarr's own (password page + the
// configured OIDC provider, chosen in Settings -> Admin -> OIDC).
export function Login({
  session,
  onLoggedIn,
  justLoggedOut = false,
  initialError = null,
}: {
  session: SessionInfo;
  onLoggedIn: () => void;
  justLoggedOut?: boolean;
  initialError?: string | null;
}) {
  const [setupToken, setSetupToken] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(initialError);
  const [busy, setBusy] = useState(false);
  const [redirecting, setRedirecting] = useState(false);
  const isFirstRun = Boolean(session.setup_required);
  const methods = session.methods;
  const showOidc = !isFirstRun && Boolean(methods.oidc);
  const oidcProvider = showOidc ? resolveProvider(methods.oidc?.provider, methods.oidc?.issuer) : null;
  const oidcLabel = oidcProvider && oidcProvider.id !== "generic" ? oidcProvider.label : "OIDC";
  const showPassword = methods.password;

  useEffect(() => {
    if (initialError) setError(initialError);
  }, [initialError]);

  useEffect(() => {
    if (!showOidc || !methods.oidc?.auto_redirect || justLoggedOut || initialError) return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("local") === "1" && showPassword) return;
    try {
      if (sessionStorage.getItem(AUTO_REDIRECT_KEY) === "1") return;
      sessionStorage.setItem(AUTO_REDIRECT_KEY, "1");
    } catch {
      /* ignore */
    }
    setRedirecting(true);
    startOidcLogin({ issuer: methods.oidc.issuer, client_id: methods.oidc.client_id }).catch((e) => {
      setRedirecting(false);
      setError(e instanceof Error ? e.message : String(e));
    });
  }, [showOidc, methods.oidc?.auto_redirect, methods.oidc?.issuer, methods.oidc?.client_id, justLoggedOut, initialError, showPassword]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (isFirstRun) {
      if (!setupToken.trim()) {
        setError("Setup token is required (check container logs)");
        return;
      }
      if (password.length < 8) {
        setError("Password must be at least 8 characters");
        return;
      }
      if (password !== confirm) {
        setError("Passwords do not match");
        return;
      }
    }
    setBusy(true);
    setError(null);
    try {
      if (isFirstRun) {
        await api.setup(password, setupToken.trim());
      } else {
        await api.login(password);
      }
      onLoggedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="bg-muted flex min-h-svh flex-col items-center justify-center gap-6 p-6 md:p-10">
      <div className="flex w-full max-w-sm flex-col gap-6">
        <a href="#" className="flex items-center gap-2 self-center font-medium" onClick={(e) => e.preventDefault()}>
          <RelayarrLogo className="size-6" />
          Relayarr
        </a>
        <div className={cn("flex flex-col gap-6")}>
          <Card>
            <CardHeader className="text-center">
              <CardTitle className="text-xl">
                {redirecting ? `Signing in with ${oidcLabel}` : isFirstRun ? "Create admin password" : "Welcome back"}
              </CardTitle>
              {isFirstRun && (
                <CardDescription>
                  First-time setup. Set a password to secure Relayarr — you can add OIDC SSO later in Settings.
                </CardDescription>
              )}
              {!isFirstRun && !redirecting && justLoggedOut && (
                <CardDescription>You have been signed out.</CardDescription>
              )}
              {!isFirstRun && !redirecting && methods.password_recovery_override && (
                <div className="flex justify-center pt-1">
                  <Badge variant="secondary" className="font-mono text-[10px]">
                    Recovery override: RELAYARR_ADMIN_PASSWORD_AUTH=true
                  </Badge>
                </div>
              )}
            </CardHeader>
            <CardContent>
              {redirecting ? (
                <div className="flex flex-col items-center gap-3 py-4 text-center" aria-busy="true">
                  <Loader2 className="size-6 animate-spin text-muted-foreground" />
                  <p className="text-sm text-muted-foreground">Redirecting to {oidcLabel}…</p>
                </div>
              ) : (
                <form onSubmit={submit}>
                  <FieldGroup>
                    {isFirstRun ? (
                      <>
                        <Field>
                          <FieldLabel htmlFor="setup-token">Setup token</FieldLabel>
                          <Input
                            id="setup-token"
                            type="text"
                            autoComplete="off"
                            spellCheck={false}
                            className="font-mono text-xs"
                            value={setupToken}
                            onChange={(e) => setSetupToken(e.target.value)}
                            placeholder="Paste token from startup logs"
                            required
                          />
                          <FieldDescription>
                            Printed once at startup in <code className="font-mono">docker logs relayarr</code>.
                          </FieldDescription>
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="password">Admin password</FieldLabel>
                          <Input
                            id="password"
                            type="password"
                            autoComplete="new-password"
                            minLength={8}
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder="At least 8 characters"
                            required
                          />
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="confirm-password">Confirm password</FieldLabel>
                          <Input
                            id="confirm-password"
                            type="password"
                            autoComplete="new-password"
                            minLength={8}
                            value={confirm}
                            onChange={(e) => setConfirm(e.target.value)}
                            required
                          />
                        </Field>
                        <Field>
                          <Button type="submit" className="w-full" disabled={busy || !setupToken.trim() || password.length < 8 || password !== confirm}>
                            {busy ? "Creating…" : "Complete setup"}
                          </Button>
                        </Field>
                      </>
                    ) : (
                      <>
                        {showOidc && (
                          <Field>
                            <Button
                              variant="outline"
                              type="button"
                              className="w-full"
                              onClick={() => {
                                setError(null);
                                startOidcLogin({ issuer: methods.oidc!.issuer, client_id: methods.oidc!.client_id }).catch((e) =>
                                  setError(String(e))
                                );
                              }}
                            >
                              {oidcProvider?.icon ? (
                                <img src={oidcProvider.icon} alt="" className={`size-4 ${oidcProvider.icon.endsWith(".svg") ? "dark:invert" : ""}`} />
                              ) : (
                                <KeyRound className="size-4" />
                              )}
                              Sign in with {oidcLabel}
                            </Button>
                          </Field>
                        )}
                        {showOidc && showPassword && (
                          <FieldSeparator className="*:data-[slot=field-separator-content]:bg-card">
                            Or continue with
                          </FieldSeparator>
                        )}
                        {showPassword ? (
                          <>
                            <Field>
                              <FieldLabel htmlFor="password">Admin password</FieldLabel>
                              <Input
                                id="password"
                                type="password"
                                autoComplete="current-password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                required
                              />
                            </Field>
                            <Field>
                              <Button type="submit" className="w-full" disabled={busy || !password}>
                                {busy ? "Signing in…" : "Login"}
                              </Button>
                            </Field>
                          </>
                        ) : (
                          !showOidc && (
                            <FieldDescription className="text-center">
                              Sign in via your SSO reverse proxy.
                            </FieldDescription>
                          )
                        )}
                      </>
                    )}
                    {error && (
                      <p role="alert" className="text-center text-sm text-destructive">
                        {error}
                      </p>
                    )}
                  </FieldGroup>
                </form>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
