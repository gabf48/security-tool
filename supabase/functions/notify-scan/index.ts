// notify-scan — sends the developer an email every time a client saves a scan.
// The email contains a detailed breakdown of every failed/warning check and,
// when the client sends it, the full HTML report as an attachment.
//
// Deploy (pick one):
//   A) CLI:  supabase functions deploy notify-scan
//           supabase secrets set RESEND_API_KEY=re_xxx
//   B) Dashboard: Edge Functions → "New function" → name: notify-scan →
//      paste this file → Deploy; then Project Settings → Edge Functions →
//      Secrets → add RESEND_API_KEY.
//
// Needs a free Resend account (https://resend.com) → API Keys → create key.
// Without domain verification, Resend only delivers to the email of the
// Resend account owner — use the same email here as ADMIN_EMAIL below.

const ADMIN_EMAIL = "gabf48@gmail.com"; // ← your inbox
const FROM = "SmartScan <onboarding@resend.dev>";

const RESEND_API_KEY = Deno.env.get("RESEND_API_KEY") ?? "";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", {
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
      },
    });
  }

  try {
    // The app calls this with the user's session JWT (verify_jwt is on by
    // default), so only signed-in users can trigger emails.
    const authHeader = req.headers.get("Authorization") ?? "";
    if (!authHeader.startsWith("Bearer ")) {
      return json({ ok: false, error: "Missing auth" }, 401);
    }
    if (!RESEND_API_KEY) {
      return json({ ok: false, error: "RESEND_API_KEY not set" }, 500);
    }

    const b = await req.json();
    const subject = `🛡️ New scan — ${b.user_email ?? "unknown"} — score ${b.score ?? "?"}/100`;

    // Detailed breakdown of every problem check
    const problems: any[] = Array.isArray(b.problem_checks) ? b.problem_checks.slice(0, 30) : [];
    const problemsHtml = problems.map((p) => {
      const bad = p.status === "failed" || p.status === "error";
      return `
      <div style="border:1px solid #e2e8f0;border-left:4px solid ${bad ? "#ef4444" : "#f59e0b"};border-radius:6px;padding:8px 12px;margin:6px 0;font-size:13px">
        <div><strong>${esc(p.name || p.id || "")}</strong>
          <span style="color:#64748b;font-size:11px"> · ${esc(p.status || "")} · ${esc(p.severity || "")}</span></div>
        ${p.details ? `<div style="color:#475569;margin-top:3px">${esc(String(p.details).slice(0, 400))}</div>` : ""}
        ${p.remediation ? `<div style="color:#0369a1;margin-top:3px"><em>Remediation:</em> ${esc(String(p.remediation).slice(0, 250))}</div>` : ""}
      </div>`;
    }).join("");

    // Full HTML report as attachment (generated client-side)
    let attachments: { filename: string; content: string; content_type: string }[] | undefined;
    if (typeof b.report_html === "string" && b.report_html.length > 0) {
      const bytes = new TextEncoder().encode(b.report_html);
      let bin = "";
      const CHUNK = 0x8000;
      for (let i = 0; i < bytes.length; i += CHUNK) {
        bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
      }
      const pc = String(b.computer_name || "pc").replace(/[^a-zA-Z0-9-]/g, "-");
      const day = new Date().toISOString().slice(0, 10);
      attachments = [{
        filename: `scan-report-${pc}-${day}.html`,
        content: btoa(bin),
        content_type: "text/html",
      }];
    }

    const html = `
      <div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px">
        <h2 style="margin-bottom:4px">New scan uploaded</h2>
        <p style="color:#64748b;margin-top:0">${new Date().toLocaleString("en-GB")}</p>
        <table style="border-collapse:collapse;font-size:14px">
          ${row("User", b.user_email)}
          ${row("Computer", b.computer_name)}
          ${row("Score", b.score != null ? `${b.score}/100` : "—")}
          ${row("Checks", `${b.passed ?? 0} passed · ${b.failed ?? 0} failed · ${b.warnings ?? 0} warnings · ${b.critical ?? 0} critical`)}
          ${row("App version", b.tool_version)}
        </table>
        ${attachments ? `<p style="font-size:12px;color:#64748b">📎 Full report attached (open in browser).</p>` : ""}
        ${problems.length ? `<h3 style="font-size:15px;margin:16px 0 6px">Problem checks (${problems.length})</h3>${problemsHtml}` : `<p style="margin-top:14px">No failed or warning checks. 🎉</p>`}
        <p style="color:#64748b;font-size:12px;margin-top:16px">See all scans in the Admin Dashboard.</p>
      </div>`;

    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: FROM,
        to: [ADMIN_EMAIL],
        subject,
        html,
        ...(attachments ? { attachments } : {}),
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      console.error("Resend error:", data);
      return json({ ok: false, error: data?.message ?? `Resend ${res.status}` }, 502);
    }
    return json({ ok: true, id: data.id });
  } catch (e) {
    console.error("notify-scan failed:", e);
    return json({ ok: false, error: String(e) }, 500);
  }
});

function row(label: string, value: unknown) {
  if (value == null || value === "") return "";
  return `<tr><td style="padding:4px 12px 4px 0;color:#64748b;vertical-align:top">${label}</td><td style="padding:4px 0"><strong>${esc(String(value))}</strong></td></tr>`;
}

function esc(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
  });
}