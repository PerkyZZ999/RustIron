// W629 (P29 Slice 9): Console Sign-In, First-Run Admin Setup (/login), and
// Console User Accounts & Roles management (/users) powered by Better Auth.
import { useNavigate } from "@tanstack/react-router";
import { KeyRound, LogIn, LogOut, UserPlus, Users } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { Link } from "@/components/console/link";
import { AnswerLine, SimpleHeader } from "@/components/console/simple";
import type { ConsoleAccountUser, ConsoleAuthStatus, ConsoleRole } from "./auth-backend";
import { useAuth } from "./auth-context";
import { AdminSetupForm, AuthAlert, SignInForm } from "./auth-gate";
import { consoleRequest, failureText } from "./console-request";
import { ChangePasswordForm } from "./password-form";
import { ConfirmDeleteButton, Crumbs, DataTable, Glyph, Page } from "./ui";

const roleDescriptions: Record<ConsoleRole, string> = {
  admin: "Full panel access, user management, and signed plan submission",
  operator: "View all server resources, draft plans, and submit signed plans",
  viewer: "Read-only access to dashboards, metrics, sites, and logs",
};

export function LoginPage() {
  const { status, refresh, signOut } = useAuth();
  const navigate = useNavigate();
  const setupRequired = status?.setup_required ?? true;

  async function handleSuccess() {
    await refresh();
    void navigate({ to: "/" });
  }

  return (
    <Page live>
      <div className="page-head">
        <div>
          <h1>{setupRequired ? "Console account setup" : "Sign in to Rustiron Console"}</h1>
          <p className="sub">
            {setupRequired
              ? "Create your first administrator account to enable Better Auth login and role-based access."
              : "Enter your Console credentials to access server administration."}
          </p>
        </div>
      </div>
      <div style={{ maxWidth: 560 }}>
        {status?.session ? (
          <section className="panel stack">
            <div className="panel-head">
              <h2>Signed in as {status.session.user.name}</h2>
              <span className="pill ok">{status.session.user.role}</span>
            </div>
            <p className="muted mono">{status.session.user.email}</p>
            <div className="row" style={{ gap: 8 }}>
              <Link className="btn primary sm" to="/users">
                Manage accounts
              </Link>
              <button type="button" className="btn quiet sm" onClick={() => void signOut()}>
                <Glyph icon={LogOut} />
                Sign out
              </button>
            </div>
          </section>
        ) : setupRequired ? (
          <AdminSetupForm onDone={handleSuccess} />
        ) : (
          <SignInForm onSignedIn={handleSuccess} />
        )}
      </div>
    </Page>
  );
}

/** W747 (QA-16): success goes to the page notice; the form keeps only its own error. */
function CreateUserForm({ onCreated }: { onCreated: (message: string) => Promise<void> }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<ConsoleRole>("operator");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    const reply = await consoleRequest("/api/accounts/users", {
      method: "POST",
      json: { name, email, password, role },
    });
    if (!reply.ok) {
      setBusy(false);
      setErr(failureText(reply, "Failed to create user.", "Could not reach the accounts API."));
      return;
    }
    setName("");
    setEmail("");
    setPassword("");
    try {
      await onCreated(`Created ${role} account for ${email}.`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="panel stack"
      onSubmit={(e) => void handleCreate(e)}
      onInvalidCapture={() => setErr(null)}
    >
      <div className="panel-head">
        <div className="row" style={{ gap: 8 }}>
          <Glyph icon={UserPlus} />
          <h2>Add Console user</h2>
        </div>
      </div>
      {err ? <AuthAlert tone="err" text={err} /> : null}
      <div className="form-grid">
        <div className="form-row">
          <label htmlFor="u-name">Full name</label>
          <input
            id="u-name"
            className="input"
            required
            minLength={2}
            maxLength={100}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Jordan Lee"
          />
        </div>
        <div className="form-row">
          <label htmlFor="u-email">Email</label>
          <input
            id="u-email"
            className="input"
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="operator@example.com"
          />
        </div>
        <div className="form-row">
          <label htmlFor="u-pass">Initial password (min 10 chars)</label>
          <input
            id="u-pass"
            className="input"
            type="password"
            required
            minLength={10}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        <div className="form-row">
          <label htmlFor="u-role">Role</label>
          <select
            id="u-role"
            className="input"
            value={role}
            onChange={(e) => setRole(e.target.value as ConsoleRole)}
          >
            <option value="admin">Admin</option>
            <option value="operator">Operator</option>
            <option value="viewer">Viewer (read-only)</option>
          </select>
        </div>
      </div>
      <p className="cap">{roleDescriptions[role]}</p>
      <div>
        <button type="submit" className="btn primary sm" disabled={busy}>
          <Glyph icon={UserPlus} />
          {busy ? "Creating…" : "Create account"}
        </button>
      </div>
    </form>
  );
}

function AccountsTable({
  users,
  currentUserId,
  onRoleChange,
  onDelete,
}: {
  users: ConsoleAccountUser[];
  currentUserId: string;
  onRoleChange: (id: string, role: ConsoleRole) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}) {
  return (
    <section className="panel flush" aria-label="Console user accounts">
      <div className="panel-head" style={{ padding: "14px 16px 10px" }}>
        <div className="row" style={{ gap: 8 }}>
          <Glyph icon={Users} />
          <h2>Console accounts ({users.length})</h2>
        </div>
        <span className="meta">Managed by Better Auth · SQLite</span>
      </div>
      <DataTable
        label="Console user accounts"
        columns={["Name", "Email", "Role", "Sessions", "Actions"]}
      >
        {users.map((u) => (
          <tr key={u.id}>
            <td>
              <strong>{u.name}</strong>
              {u.id === currentUserId ? (
                <span className="pill ok" style={{ marginLeft: 8 }}>
                  You
                </span>
              ) : null}
            </td>
            <td className="mono">{u.email}</td>
            <td>
              <select
                aria-label={`Role for ${u.email}`}
                className="input"
                value={u.role}
                onChange={(e) => void onRoleChange(u.id, e.target.value as ConsoleRole)}
              >
                <option value="admin">Admin</option>
                <option value="operator">Operator</option>
                <option value="viewer">Viewer</option>
              </select>
            </td>
            <td className="tnum">{u.activeSessions}</td>
            <td>
              <ConfirmDeleteButton
                label={`Delete ${u.email}`}
                disabled={u.id === currentUserId}
                onConfirm={() => void onDelete(u.id)}
              />
            </td>
          </tr>
        ))}
      </DataTable>
    </section>
  );
}

async function fetchConsoleUsers(): Promise<ConsoleAccountUser[] | null> {
  const reply = await consoleRequest<{ users?: ConsoleAccountUser[] }>("/api/accounts/users");
  return reply.ok ? (reply.data?.users ?? []) : null;
}

/** W791 (v0.3 item 61): "Who can sign in?" without guessing for a non-Admin. */
export function usersAnswer(
  status: ConsoleAuthStatus | null,
  resolved: boolean,
  users: ConsoleAccountUser[],
): { tone: "ok" | "warn" | "unknown"; text: string } {
  if (!resolved) return { tone: "unknown", text: "Checking who can sign in…" };
  if (status === null)
    return { tone: "unknown", text: "The sign-in service could not be reached." };
  if (status.setup_required) {
    return { tone: "warn", text: "No account exists yet. Create the first Admin." };
  }
  if (status.session?.user.role !== "admin") {
    return { tone: "unknown", text: "Only an Admin can see who else can sign in." };
  }
  const sessions = users.reduce((sum, user) => sum + user.activeSessions, 0);
  const accounts = `${users.length} ${users.length === 1 ? "account" : "accounts"}`;
  return {
    tone: "ok",
    text: `${accounts} can sign in, with ${sessions} active ${sessions === 1 ? "session" : "sessions"}.`,
  };
}

export function UsersPage() {
  const { status, resolved, refresh, signOut } = useAuth();
  const [users, setUsers] = useState<ConsoleAccountUser[]>([]);
  const [notice, setNotice] = useState<{ tone: "err" | "ok"; text: string } | null>(null);

  const loadUsers = useCallback(async () => {
    const list = await fetchConsoleUsers();
    if (list) setUsers(list);
  }, []);

  const isAdmin = status?.session?.user.role === "admin";
  useEffect(() => {
    if (!isAdmin) return undefined;
    let active = true;
    void fetchConsoleUsers().then((list) => {
      if (active && list) setUsers(list);
    });
    return () => {
      active = false;
    };
  }, [isAdmin]);

  async function handleRoleChange(id: string, role: ConsoleRole) {
    setNotice(null);
    const res = await consoleRequest(`/api/accounts/users/${id}`, {
      method: "PATCH",
      json: { role },
    });
    if (!res.ok) {
      setNotice({ tone: "err", text: failureText(res, "Role update failed.") });
      return;
    }
    setNotice({ tone: "ok", text: "Account role updated." });
    await loadUsers();
  }

  async function handleDelete(id: string) {
    setNotice(null);
    const res = await consoleRequest(`/api/accounts/users/${id}`, { method: "DELETE" });
    if (!res.ok) {
      setNotice({ tone: "err", text: failureText(res, "Could not delete account.") });
      return;
    }
    setNotice({ tone: "ok", text: "Account removed and sessions revoked." });
    await loadUsers();
  }

  async function handleRevokeOthers() {
    const res = await consoleRequest("/api/accounts/sessions/revoke-others", { method: "POST" });
    if (!res.ok) {
      setNotice({ tone: "err", text: failureText(res, "Could not sign out other sessions.") });
      return;
    }
    setNotice({ tone: "ok", text: "All other sessions for your account have been signed out." });
    await loadUsers();
  }

  const session = status?.session ?? null;
  const setupRequired = status ? status.setup_required : true;

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Users & access" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Users & access"
          answer={
            <AnswerLine tone={usersAnswer(status, resolved, users).tone}>
              {usersAnswer(status, resolved, users).text}
            </AnswerLine>
          }
        />
        {session ? (
          <div className="row" style={{ gap: 8 }}>
            <button
              type="button"
              className="btn quiet sm"
              onClick={() => void handleRevokeOthers()}
            >
              <Glyph icon={KeyRound} />
              Sign out other sessions
            </button>
            <button type="button" className="btn sm" onClick={() => void signOut()}>
              <Glyph icon={LogOut} />
              Sign out
            </button>
          </div>
        ) : (
          <Link className="btn primary sm" to="/login">
            <Glyph icon={LogIn} />
            Sign in
          </Link>
        )}
      </div>

      {notice ? <AuthAlert tone={notice.tone} text={notice.text} /> : null}

      {/* W747 (QA-16): any form action replaces the page notice. */}
      <div
        style={{ display: "contents" }}
        onSubmitCapture={() => setNotice(null)}
        onInvalidCapture={() => setNotice(null)}
      >
        {setupRequired ? (
          <AdminSetupForm
            onDone={async () => {
              await refresh();
              await loadUsers();
            }}
          />
        ) : session?.user.role === "admin" ? (
          <div className="stack">
            <AccountsTable
              users={users}
              currentUserId={session.user.id}
              onRoleChange={handleRoleChange}
              onDelete={handleDelete}
            />
            <CreateUserForm
              onCreated={async (message) => {
                setNotice({ tone: "ok", text: message });
                await loadUsers();
              }}
            />
            <ChangePasswordForm />
          </div>
        ) : session ? (
          <div className="stack">
            <YourAccountPanel session={session} />
            <ChangePasswordForm />
          </div>
        ) : (
          <SignInForm
            onSignedIn={async () => {
              await refresh();
              await loadUsers();
            }}
          />
        )}
      </div>
    </Page>
  );
}

/** A signed-in non-Admin's own account. */
function YourAccountPanel({ session }: { session: NonNullable<ConsoleAuthStatus["session"]> }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Your account</h2>
        <span className="pill ok">{session.user.role}</span>
      </div>
      <dl className="kv">
        <dt>Name</dt>
        <dd>{session.user.name}</dd>
        <dt>Email</dt>
        <dd className="mono">{session.user.email}</dd>
        <dt>Permissions</dt>
        <dd>{roleDescriptions[session.user.role]}</dd>
      </dl>
    </section>
  );
}
