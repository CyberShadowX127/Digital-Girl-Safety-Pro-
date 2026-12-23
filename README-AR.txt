# حزمة ربط VirusTotal بقسم فحص الروابط

## محتويات الحزمة
- `supabase/functions/link-check/index.ts`: كود Supabase Edge Function الذي يتصل بـ VirusTotal.
- `virustotal-integration.js`: إضافة واجهة تعرض إحصائيات الفحص ورابط التقرير.
- هذا الملف: خطوات التركيب.

## مهم قبل البدء
هذه الحزمة تفترض أن المنصة تحتوي بالفعل على:
1. عميل Supabase داخل `index.html`.
2. `window.GDS_BACKEND.scanUrl(url)` ويستدعي Edge Function باسم `link-check`.
3. حقل إدخال الرابط بالمعرّف `urlInput`.
4. مكان عرض النتيجة بالمعرّف `urlResult`.
5. دالة `window.analyzeUrl`.

إذا اختلفت هذه الأسماء في ملفك، يجب تعديل كود الواجهة ليتوافق معها قبل النشر.

## الخطوة 1: أضف كود Edge Function
في مستودع GitHub أنشئ المسار:
`supabase/functions/link-check/index.ts`

الصق محتوى الملف الموجود داخل الحزمة في هذا المسار.

## الخطوة 2: أضف سر VirusTotal في Supabase
من لوحة مشروع Supabase افتح Edge Functions ثم Secrets، وأضف:
- Name: `VIRUSTOTAL_API_KEY`
- Value: مفتاح API الخاص بك من VirusTotal

لا تضع هذا المفتاح في GitHub أو في JavaScript أو في `index.html`.

## الخطوة 3: انشر الدالة
انشر/Deploy الدالة `link-check` في مشروع Supabase الصحيح:
`kizxzeldgjebjdwspjkc`

إذا كنت تستخدم Supabase CLI:
`supabase functions deploy link-check`

## الخطوة 4: أضف ملف الواجهة
ارفع `virustotal-integration.js` في جذر الموقع بجانب `index.html`.

ثم أضف هذا السطر في `index.html` قبل `</body>` وبعد كود المنصة الحالي:
`<script src="./virustotal-integration.js"></script>`

## الخطوة 5: اختبر
افتح الموقع، افحص رابطًا عاديًا، وانتظر النتيجة. قد يعيد VirusTotal حالة `queued` أو `in-progress` إذا لم ينته التحليل في الوقت المحدد؛ عندها افتح التقرير وتحقق لاحقًا.

## ملاحظات
- الحزمة لا تستبدل `index.html` ولا تحذف وظائف Supabase الحالية.
- الكود لا يعرض المفتاح السري للمتصفح.
- فحص VirusTotal قد يخضع لحدود الاستخدام والحصة المجانية وسياسة الخدمة.
- إرسال رابط إلى VirusTotal يعني مشاركته مع خدمة VirusTotal؛ تجنب إرسال روابط خاصة أو تحتوي رموز وصول سرية.
- لا تعتبر نتيجة `harmless` ضمانًا مطلقًا للسلامة.
- الدالة تسمح بطلبات CORS من المتصفح، لذلك يُنصح بإضافة rate limiting / حماية إساءة الاستخدام قبل إتاحتها على نطاق واسع.
