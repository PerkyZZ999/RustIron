// Lightweight standalone auth gate and sign-in/setup forms, split from accounts-pages.tsx
// so the Console entry bundle does not pull in UsersPage, DataTable, or password management.
import { useNavigate, useRouterState } from "@tanstack/react-router";
import {
  AlertCircle,
  ArrowLeft,
  Check,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogIn,
  ShieldCheck,
  UserPlus,
} from "lucide-react";
import { type ReactNode, useCallback, useState } from "react";

import { BrandLockup, BrandMark } from "@/components/console/brand-logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { OTPField, OTPFieldInput, OTPFieldSeparator } from "@/components/ui/otp-field";
import { useAuth } from "./auth-context";
import { consoleRequest, failureText, type ConsoleReply } from "./console-request";
import { Glyph } from "./ui";

export function AuthAlert({ tone, text }: { tone: "err" | "ok"; text: string }) {
  return (
    <div className={tone === "err" ? "attention err" : "attention info"} role="alert">
      <Glyph icon={tone === "err" ? AlertCircle : Check} />
      <div className="att-body">{text}</div>
    </div>
  );
}

export function AdminSetupForm({ onDone }: { onDone: () => Promise<void> }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password.length < 10) {
      setErr("Password must be at least 10 characters.");
      return;
    }
    if (password !== confirm) {
      setErr("Passwords do not match.");
      return;
    }
    setBusy(true);
    setErr(null);
    const reply = await consoleRequest("/api/accounts/setup", {
      method: "POST",
      json: {
        name,
        email,
        password,
        ...(setupToken.trim() ? { setupToken: setupToken.trim() } : {}),
      },
    });
    if (!reply.ok) {
      setBusy(false);
      setErr(
        failureText(
          reply,
          `Setup failed (HTTP ${reply.status}).`,
          "Could not reach the Console authentication service.",
        ),
      );
      return;
    }
    try {
      await onDone();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="panel stack"
      onSubmit={(e) => void handleSubmit(e)}
      onInvalidCapture={() => setErr(null)}
    >
      <div className="panel-head">
        <div className="row" style={{ gap: 10 }}>
          <BrandMark className="size-7 shrink-0" />
          <h2>Create administrator account</h2>
        </div>
        <span className="pill ok">Better Auth</span>
      </div>
      <p className="muted">
        Set up the first Admin account to protect access to the Rustiron Console with secure
        HttpOnly sessions.
      </p>
      {err ? <AuthAlert tone="err" text={err} /> : null}
      <div className="form-grid">
        <div className="form-row">
          <label htmlFor="setup-name">Full name</label>
          <input
            id="setup-name"
            className="input"
            required
            minLength={2}
            maxLength={100}
            autoComplete="name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Alex Rivera"
          />
        </div>
        <div className="form-row">
          <label htmlFor="setup-email">Email address</label>
          <input
            id="setup-email"
            className="input"
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="admin@example.com"
          />
        </div>
        <div className="form-row">
          <label htmlFor="setup-pass">Password (min 10 characters)</label>
          <input
            id="setup-pass"
            className="input"
            type="password"
            required
            minLength={10}
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        <div className="form-row">
          <label htmlFor="setup-confirm">Confirm password</label>
          <input
            id="setup-confirm"
            className="input"
            type="password"
            required
            minLength={10}
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </div>
        <div className="form-row">
          <label htmlFor="setup-token">Setup token (if configured on host)</label>
          <input
            id="setup-token"
            className="input mono"
            type="password"
            autoComplete="one-time-code"
            value={setupToken}
            onChange={(e) => setSetupToken(e.target.value)}
            placeholder="Optional RUSTIRON_CONSOLE_SETUP_TOKEN"
          />
        </div>
      </div>
      <div className="row">
        <button type="submit" className="btn primary" disabled={busy}>
          <Glyph icon={UserPlus} />
          {busy ? "Creating admin…" : "Create admin account"}
        </button>
      </div>
    </form>
  );
}

/** W728: every refused second-factor code reads the same, so a refusal names no factor. */
const CODE_REFUSED = "Sign-in failed. Check your details and try again.";
const RECOVERY_CODE = /^[A-Z0-9]{4}-[A-Z0-9]{4}$/;

type SecondFactorMethod = "totp" | "recovery";

/** Item 181: five wrong codes, ten minutes, or a used code end the challenge. */
const CODE_STEP_ENDED = "This sign-in step ended. Enter your password again.";

function codeStepEnded(reply: Extract<ConsoleReply<unknown>, { ok: false }>): boolean {
  const code = (reply.data as { code?: unknown } | null)?.code;
  return (
    reply.status === 401 &&
    (code === "INVALID_TWO_FACTOR_COOKIE" || reply.code === "CODE_ALREADY_USED")
  );
}

/** The text for a refused code check: the server's wait on 429, else the generic refusal. */
function codeFailureText(reply: Extract<ConsoleReply<unknown>, { ok: false }>): string {
  if (reply.status === null) return "Could not reach the Console authentication service.";
  if (reply.status === 429) {
    return failureText(reply, "Too many attempts. Wait a minute and try again.");
  }
  return CODE_REFUSED;
}

/**
 * W728 (TOTP task 36): step 2 of sign-in for an account with a second factor, ported
 * from the refined `/login`. The challenge cookie from step 1 names the account.
 */
function SecondFactorForm({
  email,
  onBack,
  onSignedIn,
}: {
  email: string;
  onBack: (notice?: string) => void;
  onSignedIn: () => Promise<void>;
}) {
  const [method, setMethod] = useState<SecondFactorMethod>("totp");
  const [code, setCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // The step replaced the password form, so focus moves to each input as it appears.
  const focusOnMount = useCallback((input: HTMLInputElement | null) => input?.focus(), []);

  async function handleVerify(e: React.FormEvent) {
    e.preventDefault();
    const value = method === "totp" ? code : recoveryCode.trim();
    const complete = method === "totp" ? /^\d{6}$/.test(value) : RECOVERY_CODE.test(value);
    if (!complete) {
      setErr(
        method === "totp"
          ? "Enter all 6 digits from your authenticator app."
          : "Enter one recovery code, for example 7KQ4-M2XD.",
      );
      return;
    }
    setBusy(true);
    setErr(null);
    const path =
      method === "totp"
        ? "/api/auth/two-factor/verify-totp"
        : "/api/auth/two-factor/verify-backup-code";
    const reply = await consoleRequest(path, { method: "POST", json: { code: value } });
    if (!reply.ok) {
      setBusy(false);
      if (codeStepEnded(reply)) onBack(CODE_STEP_ENDED);
      else setErr(codeFailureText(reply));
      return;
    }
    try {
      await onSignedIn();
    } finally {
      setBusy(false);
    }
  }

  function switchMethod() {
    setMethod((m) => (m === "totp" ? "recovery" : "totp"));
    setErr(null);
  }

  return (
    <form
      className="motion-hero rounded-panel border border-border bg-surface p-6 shadow-[var(--shadow-float)] matte-surface sm:p-8"
      onSubmit={(e) => void handleVerify(e)}
      noValidate
    >
      <div className="mb-6 flex flex-col gap-2">
        <BrandLockup className="h-8 w-auto self-start" />
        <div className="min-w-0">
          <h2 className="text-base font-semibold leading-6 tracking-tight text-foreground">
            Enter your code
          </h2>
          <p className="truncate font-mono text-xs text-muted-foreground">Step 2 of 2 · {email}</p>
        </div>
      </div>
      <div className="space-y-4">
        {err ? <AuthAlert tone="err" text={err} /> : null}
        {method === "totp" ? (
          <div className="form-row">
            <label id="login-code-label" htmlFor="login-code">
              6-digit code from your authenticator app
            </label>
            <OTPField
              length={6}
              size="lg"
              value={code}
              autoComplete="one-time-code"
              aria-labelledby="login-code-label"
              aria-invalid={err ? true : undefined}
              onValueChange={(value) => {
                setCode(value);
                if (err) setErr(null);
              }}
              className="justify-between"
            >
              <OTPFieldInput ref={focusOnMount} id="login-code" aria-label="Digit 1" />
              <OTPFieldInput aria-label="Digit 2" />
              <OTPFieldInput aria-label="Digit 3" />
              <OTPFieldSeparator />
              <OTPFieldInput aria-label="Digit 4" />
              <OTPFieldInput aria-label="Digit 5" />
              <OTPFieldInput aria-label="Digit 6" />
            </OTPField>
            <span className="hint">The code changes every 30 seconds.</span>
          </div>
        ) : (
          <div className="form-row">
            <label htmlFor="login-recovery">Recovery code</label>
            <Input
              id="login-recovery"
              placeholder="XXXX-XXXX"
              ref={focusOnMount}
              autoComplete="off"
              spellCheck={false}
              value={recoveryCode}
              aria-invalid={err ? true : undefined}
              onChange={(e) => {
                setRecoveryCode(e.target.value.toUpperCase());
                if (err) setErr(null);
              }}
              className="font-mono tracking-wider"
            />
            <span className="hint">Each recovery code works once.</span>
          </div>
        )}
        <Button type="submit" variant="default" className="w-full" disabled={busy}>
          <Glyph icon={ShieldCheck} />
          {busy ? "Verifying…" : "Verify and sign in"}
        </Button>
        <div className="flex items-center justify-between gap-3 text-xs">
          <button
            type="button"
            onClick={() => onBack()}
            className="inline-flex min-h-8 cursor-pointer items-center gap-1 font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft aria-hidden="true" className="size-3.5" />
            Back
          </button>
          <button
            type="button"
            onClick={switchMethod}
            className="inline-flex min-h-8 cursor-pointer items-center gap-1 font-medium text-focus hover:underline"
          >
            <KeyRound aria-hidden="true" className="size-3.5" />
            {method === "totp" ? "Use a recovery code instead" : "Use the authenticator app"}
          </button>
        </div>
      </div>
      <div className="mt-6 flex items-center justify-center gap-1.5 border-t border-border pt-4 text-xs text-muted-foreground">
        <Lock aria-hidden="true" className="size-3.5" strokeWidth={1.75} />
        <span>Better Auth · second factor</span>
      </div>
    </form>
  );
}

export function SignInForm({ onSignedIn }: { onSignedIn: () => Promise<void> }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [needsCode, setNeedsCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function handleSignIn(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    const reply = await consoleRequest("/api/auth/sign-in/email", {
      method: "POST",
      json: { email, password },
    });
    if (!reply.ok) {
      setBusy(false);
      // W717: a rate-limit refusal (W694) names its wait; any other refusal stays
      // generic so it never reveals which factor failed.
      setErr(
        reply.status === null
          ? "Could not reach the Console authentication service."
          : reply.status === 429
            ? failureText(reply, "Too many sign-in attempts. Wait a minute and try again.")
            : "Invalid email or password.",
      );
      return;
    }
    // W728: an account with a second factor gets a challenge cookie, not a session.
    if ((reply.data as { twoFactorRedirect?: unknown } | null)?.twoFactorRedirect === true) {
      setBusy(false);
      setPassword("");
      setNeedsCode(true);
      return;
    }
    try {
      await onSignedIn();
    } finally {
      setBusy(false);
    }
  }

  if (needsCode) {
    return (
      <SecondFactorForm
        email={email}
        onBack={(notice) => {
          setNeedsCode(false);
          setErr(notice ?? null);
        }}
        onSignedIn={onSignedIn}
      />
    );
  }

  return (
    <form
      className="motion-hero rounded-panel border border-border bg-surface p-6 shadow-[var(--shadow-float)] matte-surface sm:p-8"
      onSubmit={(e) => void handleSignIn(e)}
      onInvalidCapture={() => setErr(null)}
    >
      <div className="mb-6 flex flex-col gap-2">
        <BrandLockup className="h-8 w-auto self-start" />
        <div className="min-w-0">
          <h2 className="text-base font-semibold leading-6 tracking-tight text-foreground">
            Sign in
          </h2>
          <p className="text-xs text-muted-foreground">Operations Console · Better Auth</p>
        </div>
      </div>
      <div className="space-y-4">
        {err ? <AuthAlert tone="err" text={err} /> : null}
        <div className="form-row">
          <label htmlFor="login-email">Email address</label>
          <Input
            id="login-email"
            type="email"
            required
            autoComplete="email"
            placeholder="operator@lab.test"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </div>
        <div className="form-row">
          <label htmlFor="login-pass">Password</label>
          <div className="relative w-full">
            <Input
              id="login-pass"
              type={showPassword ? "text" : "password"}
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="pr-9"
            />
            <button
              type="button"
              aria-label={showPassword ? "Hide password" : "Show password"}
              onClick={() => setShowPassword((v) => !v)}
              className="absolute right-2 top-1/2 z-10 grid size-7 -translate-y-1/2 cursor-pointer place-items-center rounded text-muted-foreground transition-colors hover:bg-hover hover:text-foreground"
            >
              {showPassword ? (
                <EyeOff aria-hidden="true" className="size-4" strokeWidth={1.75} />
              ) : (
                <Eye aria-hidden="true" className="size-4" strokeWidth={1.75} />
              )}
            </button>
          </div>
          <span className="hint">Authentication errors never reveal which factor failed.</span>
        </div>
        <Button type="submit" variant="default" className="w-full" disabled={busy}>
          <Glyph icon={LogIn} />
          {busy ? "Signing in…" : "Sign in"}
        </Button>
      </div>
      <div className="mt-6 flex items-center justify-center gap-1.5 border-t border-border pt-4 text-xs text-muted-foreground">
        <Lock aria-hidden="true" className="size-3.5" strokeWidth={1.75} />
        <span>Better Auth · HttpOnly Strict cookie</span>
      </div>
    </form>
  );
}

export function StandaloneAuthGate({ themeControl }: { themeControl?: ReactNode }) {
  const { status, refresh } = useAuth();
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const setupRequired = status?.setup_required ?? false;

  // W748 (QA-17): the gate stands in for the page that was asked for, so after
  // sign-in that page opens; only the sign-in page itself moves on to the Overview.
  async function handleSuccess() {
    await refresh();
    if (pathname === "/login") void navigate({ to: "/" });
  }

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-background px-4 py-10 text-foreground">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      {themeControl ? <div className="absolute right-4 top-4">{themeControl}</div> : null}
      <main id="main" className="w-full max-w-[440px]">
        <div className="mb-6 text-center">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            {setupRequired ? "Console account setup" : "Sign in to RustIron Console"}
          </h1>
          <p className="mt-1.5 text-sm text-muted-foreground">
            {setupRequired
              ? "Create your administrator account to unlock the operations panel."
              : "Sign in with your administrator or operator credentials to continue."}
          </p>
        </div>
        {setupRequired ? (
          <AdminSetupForm onDone={handleSuccess} />
        ) : (
          <SignInForm onSignedIn={handleSuccess} />
        )}
      </main>
    </div>
  );
}
