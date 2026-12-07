// Item 181: a signed-in user changes their own password. The server always
// ends the account's other sessions (auth-sign-in.ts).
import { AlertCircle, Check, KeyRound } from "lucide-react";
import { useState } from "react";

import { consoleRequest, failureText } from "./console-request";
import { Glyph } from "./ui";

const MIN_PASSWORD = 10;
const MAX_PASSWORD = 128;

export function ChangePasswordForm() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: "err" | "ok"; text: string } | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (next !== again) {
      setNotice({ tone: "err", text: "The new passwords do not match." });
      return;
    }
    setBusy(true);
    setNotice(null);
    const reply = await consoleRequest("/api/auth/change-password", {
      method: "POST",
      json: { currentPassword: current, newPassword: next },
    });
    setBusy(false);
    if (!reply.ok) {
      const wrong = (reply.data as { code?: unknown } | null)?.code === "INVALID_PASSWORD";
      setNotice({
        tone: "err",
        text: wrong
          ? "Your current password is not right."
          : failureText(reply, "The password was not changed."),
      });
      return;
    }
    setCurrent("");
    setNext("");
    setAgain("");
    setNotice({ tone: "ok", text: "Password changed. Your other sessions are signed out." });
  }

  const field = (
    id: string,
    label: string,
    value: string,
    set: (v: string) => void,
    auto: string,
  ) => (
    <div className="form-row">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className="input"
        type="password"
        required
        minLength={auto === "current-password" ? 1 : MIN_PASSWORD}
        maxLength={MAX_PASSWORD}
        autoComplete={auto}
        value={value}
        onChange={(e) => set(e.target.value)}
      />
    </div>
  );

  return (
    <form
      className="panel stack"
      onSubmit={(e) => void submit(e)}
      onInvalidCapture={() => setNotice(null)}
      aria-labelledby="pw-title"
    >
      <div className="panel-head">
        <div className="row" style={{ gap: 8 }}>
          <Glyph icon={KeyRound} />
          <h2 id="pw-title">Your password</h2>
        </div>
      </div>
      {notice ? (
        <div
          className={notice.tone === "err" ? "attention err" : "attention info"}
          role={notice.tone === "err" ? "alert" : "status"}
        >
          <Glyph icon={notice.tone === "err" ? AlertCircle : Check} />
          <div className="att-body">{notice.text}</div>
        </div>
      ) : null}
      <div className="form-grid">
        {field("pw-current", "Your current password", current, setCurrent, "current-password")}
        {field("pw-new", "New password", next, setNext, "new-password")}
        {field("pw-again", "New password again", again, setAgain, "new-password")}
      </div>
      <p className="cap">At least 10 characters. Changing it signs out your other sessions.</p>
      <div>
        <button type="submit" className="btn sm" disabled={busy}>
          {busy ? "Changing…" : "Change password"}
        </button>
      </div>
    </form>
  );
}
