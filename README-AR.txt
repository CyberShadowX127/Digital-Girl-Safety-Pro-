حزمة إضافة VirusTotal إلى قسم فحص الروابط المشبوهة

الملفات:
- virustotal-integration.js: واجهة مستقلة تستدعي دالة link-check وتعرض نتائج المحركات.
- supabase/functions/link-check/index.ts: Edge Function تتصل بـ VirusTotal وتبقي مفتاحه على الخادم.

1) في Supabase > Edge Functions > Secrets تأكد من وجود:
   Name: VIRUSTOTAL_API_KEY
   Value: مفتاحك الخاص من VirusTotal
   لا تضع هذا المفتاح في GitHub أو JavaScript.

2) حدّث الملف الموجود في GitHub بهذا المسار تحديدًا:
   supabase/functions/link-check/index.ts
   استخدم ملف index.ts الموجود داخل مجلدات الحزمة. لا تضعه في جذر المستودع.
   ثم انشر/Deploy الدالة link-check في مشروع Supabase الجديد.

3) افتح virustotal-integration.js واستبدل:
   PASTE_YOUR_NEW_SUPABASE_PUBLISHABLE_KEY_HERE
   بمفتاح Publishable الخاص بمشروع Supabase الجديد. لا تستخدم Secret key ولا مفتاح VirusTotal.

4) ارفع virustotal-integration.js بجانب index.html في جذر GitHub.

5) في index.html أضف قبل </body> مباشرة وبعد سكريبتات المنصة:
   <script type="module" src="./virustotal-integration.js"></script>

6) اختبر زر الفحص المعتاد. يجب أن يبقى التحليل المحلي ويضاف تحته تقرير VirusTotal.
   إذا كانت الحالة queued أو in-progress فالتحليل لم يكتمل بعد؛ افتح التقرير لاحقًا.

ملاحظات:
- لا ترفع ZIP نفسه وتتوقع تشغيله.
- لا تستبدل index.html كاملًا.
- لا تنشئ Edge Function ثانية؛ حدّث الدالة link-check الحالية.
- هذا الإصدار يفترض وجود العناصر urlInput وurlResult ودالة window.analyzeUrl في الصفحة.
- CORS مضبوط على نطاق GitHub Pages المذكور. إذا تغير النطاق عدّل Access-Control-Allow-Origin.
- إرسال الرابط إلى VirusTotal يشاركه مع الخدمة؛ لا تفحص روابط خاصة أو تحوي رموز وصول.
- Harmless لا يعني ضمان السلامة. أضف rate limiting قبل إتاحة الفحص العام على نطاق واسع.
