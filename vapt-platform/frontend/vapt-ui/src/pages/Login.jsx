import { useEffect, useRef, useState } from "react";

import api, { errText } from "../api/client";
import { useThreeScene } from "../components/cc/ccHooks";
import "../login.css";

function deviceLabel() {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

/** Decorative wireframe globe with a sweeping scan ring. No data is shown here. */
function ScanGlobe() {
  const ref = useRef(null);
  useThreeScene(
    ref,
    ({ scene, camera, THREE }) => {
      camera.position.set(0, 0, 11);
      const group = new THREE.Group();
      scene.add(group);

      const globe = new THREE.LineSegments(
        new THREE.WireframeGeometry(new THREE.IcosahedronGeometry(2.6, 3)),
        new THREE.LineBasicMaterial({ color: 0x2e7bff, transparent: true, opacity: 0.34 }),
      );
      group.add(globe);
      group.add(new THREE.Mesh(
        new THREE.SphereGeometry(2.52, 48, 48),
        new THREE.MeshBasicMaterial({ color: 0x061227, transparent: true, opacity: 0.9 }),
      ));

      const pointGeometry = new THREE.BufferGeometry();
      const positions = [];
      for (let i = 0; i < 90; i += 1) {
        const phi = Math.acos(1 - (2 * (i + 0.5)) / 90);
        const theta = Math.PI * (1 + Math.sqrt(5)) * i;
        positions.push(2.62 * Math.sin(phi) * Math.cos(theta), 2.62 * Math.cos(phi), 2.62 * Math.sin(phi) * Math.sin(theta));
      }
      pointGeometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
      group.add(new THREE.Points(pointGeometry, new THREE.PointsMaterial({ color: 0x5ce1ff, size: 0.06, transparent: true, opacity: 0.9 })));

      const rings = [3.1, 3.5].map((radius, index) => {
        const ring = new THREE.Mesh(
          new THREE.TorusGeometry(radius, 0.012, 8, 160),
          new THREE.MeshBasicMaterial({ color: index ? 0x2e7bff : 0x5ce1ff, transparent: true, opacity: index ? 0.35 : 0.7 }),
        );
        ring.rotation.x = Math.PI / 2.3 + index * 0.5;
        scene.add(ring);
        return ring;
      });
      const sweep = new THREE.Mesh(
        new THREE.TorusGeometry(2.66, 0.02, 8, 120),
        new THREE.MeshBasicMaterial({ color: 0x5ce1ff, transparent: true, opacity: 0.85 }),
      );
      sweep.rotation.x = Math.PI / 2;
      group.add(sweep);

      return {
        update(t, _dt, size) {
          // Pull the camera back on narrow or short panels so the rings always fit.
          const aspect = size && size.height ? size.width / size.height : 1;
          camera.position.z = 11 / Math.min(1, Math.max(0.45, aspect * 0.95));
          group.rotation.y = t * 0.12;
          group.rotation.x = 0.25 + Math.sin(t * 0.2) * 0.05;
          rings[0].rotation.z = t * 0.25;
          rings[1].rotation.z = -t * 0.16;
          const y = Math.sin(t * 0.7) * 2.5;
          sweep.position.y = y;
          sweep.scale.setScalar(Math.max(0.05, Math.sqrt(Math.max(0, 1 - (y / 2.66) ** 2))));
        },
      };
    },
    [],
  );
  return <div ref={ref} className="lg-globe" aria-hidden="true" />;
}

const PASSWORD_RULES = "At least 12 characters. Not a common password, and not your username or e-mail name.";

function readSetupTicket() {
  if (typeof window === "undefined") return "";
  return new URLSearchParams(window.location.search).get("setup") || "";
}

function Brand({ mobile = false }) {
  return (
    <div className={mobile ? "lg-brand lg-brand--mobile" : "lg-brand"}>
      <svg width={mobile ? 22 : 26} height={mobile ? 22 : 26} viewBox="0 0 22 22" aria-hidden="true">
        <circle cx="11" cy="11" r="9" stroke="#5ce1ff" strokeWidth="2" fill="none" />
        <circle cx="11" cy="11" r="3" fill="#5ce1ff" />
      </svg>
      VAPTICOM
    </div>
  );
}

/** New password + confirmation, shared by the set-up link and the forced change at sign-in. */
function NewPasswordFields({ value, confirm, onChange, onConfirm }) {
  const [show, setShow] = useState(false);
  return (
    <>
      <label className="lg-field">
        <span>New password</span>
        <span className="lg-password">
          <input name="new-password" type={show ? "text" : "password"} autoComplete="new-password" autoFocus value={value} onChange={onChange} />
          <button type="button" onClick={() => setShow((v) => !v)} aria-pressed={show}>{show ? "Hide" : "Show"}</button>
        </span>
      </label>
      <p className="lg-rules">{PASSWORD_RULES}</p>
      <label className="lg-field">
        <span>Confirm new password</span>
        <input name="confirm-password" type={show ? "text" : "password"} autoComplete="new-password" value={confirm} onChange={onConfirm} />
      </label>
    </>
  );
}

function checkNewPassword(pw, confirm) {
  if (pw.length < 12) return "Use at least 12 characters.";
  if (pw !== confirm) return "The two passwords don't match.";
  return "";
}

/** MFA enrolment required by policy, during sign-in. */
function MfaEnrollStep({ onStart, onFinish, onCancel, isSubmitting, error }) {
  const [setup, setSetup] = useState(null);
  const [startError, setStartError] = useState("");
  const [code, setCode] = useState("");
  const [localError, setLocalError] = useState("");
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    onStart().then(setSetup).catch((err) => setStartError(errText(err, "Couldn't start the set-up. Sign in again.")));
  }, [onStart]);

  const submit = (event) => {
    event.preventDefault();
    if (!/^\d{6,8}$/.test(code)) return setLocalError("Enter the 6-digit code from your authenticator app.");
    setLocalError("");
    return onFinish(code);
  };

  const shown = localError || startError || error;
  return (
    <form className="lg-card" onSubmit={submit} noValidate>
      <Brand mobile />
      <h1>Set up two-step sign-in</h1>
      <p className="lg-lead">Your organisation requires a second step. Scan the code with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…), then enter the 6-digit code it shows.</p>
      {shown ? <p className="lg-error" role="alert">{shown}</p> : null}
      {setup ? (
        <div className="lg-qr">
          {setup.qr_svg ? <img src={setup.qr_svg} alt="QR code for your authenticator app" /> : null}
          <span className="lg-rules">Can't scan? Enter this key:</span>
          <code>{setup.manual_entry_key}</code>
        </div>
      ) : !startError ? <p className="lg-lead">Preparing your code…</p> : null}
      <label className="lg-field">
        <span>Code from the app</span>
        <input className="lg-code" name="one-time-code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={code}
          onChange={(e) => { setLocalError(""); setCode(e.target.value.replace(/\D/g, "")); }} />
      </label>
      <button className="lg-submit" type="submit" disabled={isSubmitting || !setup}>{isSubmitting ? "Checking…" : "Turn on and sign in"}</button>
      <button type="button" className="lg-link" onClick={onCancel}>Cancel</button>
    </form>
  );
}

/** A temporary password set by an administrator must be replaced before the first session. */
function PasswordChangeStep({ onSubmit, onCancel, isSubmitting, error }) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [localError, setLocalError] = useState("");
  const submit = (event) => {
    event.preventDefault();
    const problem = checkNewPassword(pw, confirm);
    if (problem) return setLocalError(problem);
    setLocalError("");
    return onSubmit(pw);
  };
  const shown = localError || error;
  return (
    <form className="lg-card" onSubmit={submit} noValidate>
      <Brand mobile />
      <h1>Choose your own password</h1>
      <p className="lg-lead">You signed in with a temporary password. Replace it to continue.</p>
      {shown ? <p className="lg-error" role="alert">{shown}</p> : null}
      <NewPasswordFields value={pw} confirm={confirm} onChange={(e) => { setLocalError(""); setPw(e.target.value); }} onConfirm={(e) => { setLocalError(""); setConfirm(e.target.value); }} />
      <button className="lg-submit" type="submit" disabled={isSubmitting}>{isSubmitting ? "Saving…" : "Save and sign in"}</button>
      <button type="button" className="lg-link" onClick={onCancel}>Cancel</button>
    </form>
  );
}

/** Opened from the e-mailed one-time link (/login?setup=...). */
function SetupLinkForm({ ticket, onDone }) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (event) => {
    event.preventDefault();
    const problem = checkNewPassword(pw, confirm);
    if (problem) return setError(problem);
    setBusy(true);
    setError("");
    try {
      const res = await api.post("/auth/password/setup", { ticket, new_password: pw });
      onDone({ username: res.data.username, message: res.data.message || "Password saved. You can sign in now." });
    } catch (err) {
      setError(err?.response?.status === 401
        ? "This link has expired or was already used. Ask your administrator for a new one, or use \"Forgot password\"."
        : errText(err, "Couldn't save the password."));
    } finally {
      setBusy(false);
    }
    return null;
  };
  return (
    <form className="lg-card" onSubmit={submit} noValidate>
      <Brand mobile />
      <h1>Set your password</h1>
      <p className="lg-lead">Choose the password for your Vapticom account. This link works once.</p>
      {error ? <p className="lg-error" role="alert">{error}</p> : null}
      <NewPasswordFields value={pw} confirm={confirm} onChange={(e) => { setError(""); setPw(e.target.value); }} onConfirm={(e) => { setError(""); setConfirm(e.target.value); }} />
      <button className="lg-submit" type="submit" disabled={busy}>{busy ? "Saving…" : "Save password"}</button>
      <button type="button" className="lg-link" onClick={() => onDone(null)}>Back to sign in</button>
    </form>
  );
}

function ForgotForm({ onBack }) {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (event) => {
    event.preventDefault();
    if (!/^\S+@\S+\.\S+$/.test(email.trim())) return setError("Enter the e-mail address of your account.");
    setBusy(true);
    setError("");
    try {
      const res = await api.post("/auth/password/forgot", { email: email.trim() });
      setSent(res.data.message || "If that address belongs to an account, a reset link is on its way.");
    } catch (err) {
      setError(errText(err, "Couldn't send the request. Try again in a minute."));
    } finally {
      setBusy(false);
    }
    return null;
  };
  return (
    <form className="lg-card" onSubmit={submit} noValidate>
      <Brand mobile />
      <h1>Reset your password</h1>
      <p className="lg-lead">We'll e-mail a one-time link to set a new password. Accounts that sign in with SSO or the company directory reset their password there.</p>
      {error ? <p className="lg-error" role="alert">{error}</p> : null}
      {sent ? <p className="lg-ok" role="status">{sent}</p> : (
        <>
          <label className="lg-field">
            <span>E-mail</span>
            <input name="email" type="email" autoComplete="email" autoFocus value={email} onChange={(e) => { setError(""); setEmail(e.target.value); }} />
          </label>
          <button className="lg-submit" type="submit" disabled={busy}>{busy ? "Sending…" : "Send reset link"}</button>
        </>
      )}
      <button type="button" className="lg-link" onClick={onBack}>Back to sign in</button>
    </form>
  );
}

export default function Login({
  onLogin, onStartSso, onCancelMfa, isSubmitting = false, errorMessage = "", awaitingMfa = false, authConfig,
  step = null, onStepPassword, onStepMfaStart, onStepMfaFinish, onCancelStep,
}) {
  const [form, setForm] = useState({ username: "", password: "", otpCode: "", captchaToken: "" });
  const [showPassword, setShowPassword] = useState(false);
  const [localError, setLocalError] = useState("");
  const [mode, setMode] = useState(() => (readSetupTicket() ? "setup" : "signin"));
  const [setupTicket] = useState(readSetupTicket);
  const [okMessage, setOkMessage] = useState("");
  const codeRef = useRef(null);

  const policy = authConfig?.policy || {};
  const providers = authConfig?.providers || [];
  const allowLocal = policy.allow_local_login !== false;
  const needsCode = Boolean(policy.captcha_enabled);
  const error = localError || errorMessage;

  useEffect(() => {
    if (awaitingMfa) codeRef.current?.focus();
  }, [awaitingMfa]);

  const set = (key) => (event) => {
    setLocalError("");
    setForm((current) => ({ ...current, [key]: event.target.value }));
  };

  const submit = (event) => {
    event.preventDefault();
    setOkMessage("");
    if (!form.username.trim() || !form.password) return setLocalError("Enter your username and password.");
    if (awaitingMfa && !/^\d{6,8}$/.test(form.otpCode.trim())) return setLocalError("Enter the 6-digit verification code.");
    if (needsCode && !form.captchaToken.trim()) return setLocalError("Enter the access code your administrator gave you.");
    return onLogin?.({ ...form, deviceName: deviceLabel() });
  };

  const backToPassword = () => {
    setForm((current) => ({ ...current, otpCode: "" }));
    setLocalError("");
    onCancelMfa?.();
  };

  const leaveSetup = (result) => {
    window.history.replaceState(null, "", "/");
    setMode("signin");
    if (result) {
      setOkMessage(result.message);
      setForm((current) => ({ ...current, username: result.username || current.username, password: "" }));
    }
  };

  let card;
  if (step?.kind === "password_change") {
    card = <PasswordChangeStep onSubmit={onStepPassword} onCancel={onCancelStep} isSubmitting={isSubmitting} error={errorMessage} />;
  } else if (step?.kind === "mfa_enroll") {
    card = <MfaEnrollStep onStart={onStepMfaStart} onFinish={onStepMfaFinish} onCancel={onCancelStep} isSubmitting={isSubmitting} error={errorMessage} />;
  } else if (mode === "setup") {
    card = <SetupLinkForm ticket={setupTicket} onDone={leaveSetup} />;
  } else if (mode === "forgot") {
    card = <ForgotForm onBack={() => setMode("signin")} />;
  } else {
    card = (
      <form className="lg-card" onSubmit={submit} noValidate>
        <Brand mobile />
        <h1>{awaitingMfa ? "Verify it's you" : "Sign in"}</h1>
        <p className="lg-lead">
          {awaitingMfa
            ? "Enter the 6-digit code from your authenticator app, or the code we emailed you."
            : allowLocal ? "Use your Vapticom account." : "Password sign-in is turned off. Use single sign-on."}
        </p>

        {okMessage && !error ? <p className="lg-ok" role="status">{okMessage}</p> : null}
        {error ? <p className="lg-error" role="alert">{error}</p> : null}

        {allowLocal && !awaitingMfa ? (
          <>
            <label className="lg-field">
              <span>Username</span>
              <input name="username" autoComplete="username" autoCapitalize="none" spellCheck="false" autoFocus={!form.username} value={form.username} onChange={set("username")} />
            </label>
            <label className="lg-field">
              <span>Password</span>
              <span className="lg-password">
                <input name="password" type={showPassword ? "text" : "password"} autoComplete="current-password" autoFocus={Boolean(form.username)} value={form.password} onChange={set("password")} />
                <button type="button" onClick={() => setShowPassword((v) => !v)} aria-pressed={showPassword}>{showPassword ? "Hide" : "Show"}</button>
              </span>
            </label>
            {needsCode ? (
              <label className="lg-field">
                <span>Access code</span>
                <input name="access-code" autoComplete="off" value={form.captchaToken} onChange={set("captchaToken")} />
                <small>Required by your administrator for every sign-in.</small>
              </label>
            ) : null}
          </>
        ) : null}

        {allowLocal && awaitingMfa ? (
          <label className="lg-field">
            <span>Verification code</span>
            <input ref={codeRef} className="lg-code" name="one-time-code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={form.otpCode}
              onChange={(event) => { setLocalError(""); setForm((current) => ({ ...current, otpCode: event.target.value.replace(/\D/g, "") })); }} />
            <small>Signing in as <strong>{form.username}</strong></small>
          </label>
        ) : null}

        {allowLocal ? (
          <button className="lg-submit" type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Signing in…" : awaitingMfa ? "Verify and sign in" : "Sign in"}
          </button>
        ) : null}
        {awaitingMfa ? <button type="button" className="lg-link" onClick={backToPassword}>Use a different account</button> : null}
        {allowLocal && !awaitingMfa ? <button type="button" className="lg-link" onClick={() => { setLocalError(""); setMode("forgot"); }}>Forgot password?</button> : null}

        {providers.length && !awaitingMfa ? (
          <div className="lg-sso">
            {allowLocal ? <p className="lg-or"><span>or</span></p> : null}
            {providers.map((provider) => (
              <button key={provider.id} type="button" className="lg-sso__btn" onClick={() => onStartSso?.(provider.id)}>
                Continue with {provider.name}
              </button>
            ))}
          </div>
        ) : null}

        <p className="lg-foot">
          No account? Ask your Vapticom administrator to create one.
          <br />
          Authorized users only. Sign-ins are logged.
        </p>
      </form>
    );
  }

  return (
    <div className="lg">
      <aside className="lg-side">
        <Brand />
        <ScanGlobe />
        <div className="lg-side__copy">
          <h2>Vulnerability assessment and penetration testing, in one console.</h2>
          <ul>
            <li>Network, web and mobile scanning</li>
            <li>Findings ranked by real-world exploitation</li>
            <li>Reports your auditors can read</li>
          </ul>
        </div>
      </aside>

      <main className="lg-main">{card}</main>
    </div>
  );
}
