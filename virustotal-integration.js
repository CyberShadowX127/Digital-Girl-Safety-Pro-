// Load this file AFTER the existing index.html module script.
// It uses the existing window.GDS_BACKEND.scanUrl(url) connection.
(() => {
  const install = () => {
    if (typeof window.analyzeUrl !== "function" || !window.GDS_BACKEND?.scanUrl) {
      console.warn("VirusTotal integration: existing analyzeUrl / GDS_BACKEND.scanUrl not found.");
      return;
    }
    if (window.__gdsVirusTotalInstalled) return;
    window.__gdsVirusTotalInstalled = true;

    const originalAnalyze = window.analyzeUrl;
    window.analyzeUrl = async function (...args) {
      const result = originalAnalyze.apply(this, args);
      const raw = document.getElementById("urlInput")?.value?.trim();
      const output = document.getElementById("urlResult");
      if (!raw || !output) return result;

      const box = document.createElement("section");
      box.className = "notice warn";
      box.style.marginTop = "12px";
      box.textContent = "جارٍ فحص الرابط عبر VirusTotal…";
      output.appendChild(box);

      try {
        const data = await window.GDS_BACKEND.scanUrl(raw);
        if (data?.error) throw new Error(data.error);

        const stats = data?.stats || {};
        const labels = [
          ["اكتشاف ضار", stats.malicious],
          ["مشبوه", stats.suspicious],
          ["لم يكتشف تهديدًا", stats.harmless],
          ["لم يصدر حكم", stats.undetected],
          ["انتهت المهلة", stats.timeout],
          ["إجمالي المحركات", stats.total],
        ];

        box.replaceChildren();
        const heading = document.createElement("strong");
        heading.textContent = "نتيجة VirusTotal";
        box.appendChild(heading);

        const verdict = document.createElement("p");
        verdict.textContent =
          data.status !== "completed" ? "الحالة: التحليل ما زال قيد التنفيذ." :
          data.verdict === "malicious" ? "مستوى الخطورة: ضار — تم رصد اكتشافات ضارة." :
          data.verdict === "suspicious" ? "مستوى الخطورة: مشبوه — توجد محركات صنفته كمشبوه." :
          "مستوى الخطورة: لم تسجل المحركات المشاركة اكتشافًا ضارًا أو مشبوهًا.";
        box.appendChild(verdict);

        const list = document.createElement("ul");
        for (const [label, value] of labels) {
          const item = document.createElement("li");
          item.textContent = `${label}: ${Number(value || 0)}`;
          list.appendChild(item);
        }
        box.appendChild(list);

        const note = document.createElement("p");
        note.textContent = "عدم اكتشاف تهديد لا يضمن أن الرابط آمن.";
        box.appendChild(note);

        if (data.checked_at) {
          const time = document.createElement("p");
          time.textContent = "وقت الفحص: " + new Date(data.checked_at).toLocaleString("ar-EG");
          box.appendChild(time);
        }

        if (data.permalink) {
          const link = document.createElement("a");
          link.href = data.permalink;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = "فتح تقرير VirusTotal";
          box.appendChild(link);
        }
        box.className = data.verdict === "malicious" ? "notice danger" :
          data.verdict === "suspicious" || data.status !== "completed" ? "notice warn" : "notice good";
      } catch (error) {
        box.className = "notice warn";
        box.textContent = "تعذر إكمال فحص VirusTotal: " + (error?.message || "خطأ غير معروف");
      }
      return result;
    };
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", install, { once: true });
  } else {
    install();
  }
})();
