
const corsHeaders = {
  "Access-Control-Allow-Origin": "https://cybershadowx127.github.io",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return json({ error: "Method not allowed" }, 405);
  }

  try {
    const apiKey = Deno.env.get("VIRUSTOTAL_API_KEY");

    if (!apiKey) {
      return json({ error: "VirusTotal API key is not configured" }, 500);
    }

    const body = await req.json();
    const rawUrl = String(body?.url || "").trim();

    if (!rawUrl || rawUrl.length > 2048) {
      return json({ error: "Invalid URL" }, 400);
    }

    let parsed: URL;

    try {
      parsed = new URL(rawUrl);
    } catch {
      return json({ error: "Invalid URL format" }, 400);
    }

    if (!["http:", "https:"].includes(parsed.protocol)) {
      return json({ error: "Only HTTP and HTTPS URLs are allowed" }, 400);
    }

    if (parsed.username || parsed.password) {
      return json({ error: "URLs containing credentials are not allowed" }, 400);
    }

    // Submit URL for analysis.
    const submit = await fetch(
      "https://www.virustotal.com/api/v3/urls",
      {
        method: "POST",
        headers: {
          "x-apikey": apiKey,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ url: parsed.href }),
      },
    );

    if (!submit.ok) {
      const errorText = await submit.text();
      console.error("VirusTotal submission error:", submit.status, errorText);

      return json({
        error: submit.status === 429
          ? "VirusTotal rate limit reached"
          : "VirusTotal submission failed",
        status: submit.status,
      }, submit.status === 429 ? 429 : 502);
    }

    const submitted = await submit.json();
    const analysisId = submitted?.data?.id;

    if (!analysisId) {
      return json({ error: "Missing VirusTotal analysis ID" }, 502);
    }

    // Retrieve actual analysis results.
    const report = await fetch(
      `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`,
      {
        headers: { "x-apikey": apiKey },
      },
    );

    if (!report.ok) {
      return json({
        error: "Analysis submitted; report is not available yet",
        verdict: "pending",
        analysis_id: analysisId,
        source: "VirusTotal",
        checked_at: new Date().toISOString(),
      });
    }

    const result = await report.json();
    const attributes = result?.data?.attributes || {};
    const stats = attributes.stats || {};

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);

    const completed = attributes.status === "completed";

    let verdict = "pending";

    if (completed) {
      if (malicious > 0) verdict = "malicious";
      else if (suspicious > 0) verdict = "suspicious";
      else verdict = "not_listed";
    }

    const urlId = btoa(parsed.href)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");

    return json({
      success: true,
      source: "VirusTotal",
      verdict,
      status: attributes.status || "queued",
      stats: {
        malicious,
        suspicious,
        harmless,
        undetected,
        total: malicious + suspicious + harmless + undetected,
      },
      analysis_id: analysisId,
      checked_at: new Date().toISOString(),
      permalink: `https://www.virustotal.com/gui/url/${urlId}`,
      message: completed
        ? "Analysis completed"
        : "Analysis is still processing",
    });

  } catch (error) {
    console.error("Link check error:", error);

    return json({
      error: "Internal scanning service error",
    }, 500);
  }
});
