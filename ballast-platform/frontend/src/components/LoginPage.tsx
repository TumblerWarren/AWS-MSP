import { useState } from "react";
import { Shield } from "lucide-react";
import { api, errorMessage, type SessionStatus } from "../api";

export function LoginPage({
  session,
  sessionError,
  onRetrySession,
  onSignedIn,
}: {
  session: SessionStatus | null;
  sessionError: string;
  onRetrySession: () => void;
  onSignedIn: (next: SessionStatus) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const displayedError = error || sessionError;

  return (
    <main className="console-login">
      <section className="login-panel">
        <div className="console-login-brand">
          <Shield aria-hidden="true" />
          <strong>Ballast</strong>
          <span>IaC drift management</span>
        </div>
        <h1>Sign in to Ballast</h1>
        <p className="console-login-description">Use your platform credentials to continue.</p>
        {session ? (
          <form
            className="space-y-4"
            onSubmit={async event => {
              event.preventDefault();
              if (busy) return;
              setBusy(true);
              setError("");
              try {
                await api.login(username, password);
                const signedIn = await api.session();
                if (!signedIn.authenticated) {
                  setError("Allow cookies for this site and sign in again.");
                  return;
                }
                setPassword("");
                onSignedIn(signedIn);
              } catch (err) {
                setError(errorMessage(err, "Sign-in failed. Try again."));
              } finally {
                setBusy(false);
              }
            }}
          >
            <label className="block text-sm font-medium">
              Username
              <input
                name="username"
                autoComplete="username"
                required
                value={username}
                onChange={event => setUsername(event.target.value)}
                className="mt-2 w-full rounded-md border border-console-border bg-console-surface px-3 py-2"
              />
            </label>
            <label className="block text-sm font-medium">
              Password
              <input
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={event => setPassword(event.target.value)}
                className="mt-2 w-full rounded-md border border-console-border bg-console-surface px-3 py-2"
              />
            </label>
            {displayedError && (
              <p role="alert" className="text-sm text-console-error">
                {displayedError}
              </p>
            )}
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-md bg-console-primary px-4 py-2 font-semibold text-console-on-primary hover:bg-console-accent disabled:opacity-60"
            >
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
        ) : displayedError ? (
          <>
            <p role="alert" className="mb-3 text-sm text-console-error">
              {displayedError}
            </p>
            <button
              type="button"
              className="text-sm font-medium text-console-success underline"
              onClick={onRetrySession}
            >
              Try again
            </button>
          </>
        ) : (
          <p role="status" className="text-sm text-console-text">
            Checking session…
          </p>
        )}
      </section>
    </main>
  );
}
