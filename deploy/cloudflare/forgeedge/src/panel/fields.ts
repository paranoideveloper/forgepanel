/**
 * The panel's field table: every configurable key, with the type and the words
 * the operator sees. Text is Persian — the audience is Persian.
 *
 * It is a TABLE rather than sixty hand-written form blocks so that the UI and
 * the schema cannot drift apart: a key added to EdgeConfig with no row here
 * shows up in the Expert tab's JSON and nowhere else. `panel-fields.test.ts`
 * compares the two and fails on any key with no row.
 *
 * `path` is dotted and addresses the config object directly, so binding needs no
 * per-field code. `simple: true` marks the handful of settings a beginner needs;
 * the panel's Simple mode shows only those, and a group with none is hidden.
 */

export type FieldKind = 'text' | 'password' | 'number' | 'bool' | 'select' | 'lines' | 'csv';

export interface Field {
  path: string;
  label: string;
  kind: FieldKind;
  /** Shown under the control. Say what it does and what it costs, not what it is. */
  help?: string;
  options?: readonly string[];
  placeholder?: string;
  min?: number;
  max?: number;
  /** Marks a control whose effect is destructive or easy to misjudge. */
  caution?: boolean;
  /** Shown in Simple mode (a beginner's short view). */
  simple?: boolean;
}

export interface Group {
  id: string;
  title: string;
  /** One line under the group title. */
  blurb?: string;
  fields: Field[];
}

export const GROUPS: readonly Group[] = [
  {
    id: 'identity',
    title: 'هویت',
    blurb: 'چیزی که کانفیگ اعلام می‌کند و رمزهایی که وقتی کاربر رمز خودش را ندارد استفاده می‌شود.',
    fields: [
      { path: 'protocols', label: 'پروتکل‌ها', kind: 'csv', placeholder: 'vless,trojan', simple: true,
        help: 'vless، trojan یا هر دو.' },
      { path: 'vlessUUID', label: 'شناسه VLESS (UUID)', kind: 'text',
        help: 'فقط برای کاربرهایی که رمز اختصاصی ندارند.' },
      { path: 'trojanPassword', label: 'رمز Trojan', kind: 'password' },
      { path: 'wsPathSalt', label: 'نمک مسیر WebSocket', kind: 'password',
        help: 'در ساخت مسیر استفاده می‌شود تا ثابت ولی حدس‌ناپذیر بماند. عوض کردنش همه مسیرها را عوض می‌کند.',
        caution: true },
    ],
  },
  {
    id: 'addressing',
    title: 'آدرس‌دهی',
    blurb: 'کلاینت‌ها به کجا وصل می‌شوند و اشتراک کدام پورت‌ها را می‌دهد.',
    fields: [
      { path: 'customDomain', label: 'دامنه اختصاصی', kind: 'text', placeholder: 'edge.example.com',
        help: 'یک نام دامنه اضافه که این Worker هم روی آن جواب می‌دهد.' },
      { path: 'ports', label: 'پورت‌های فعال', kind: 'csv', placeholder: '443,2053,2083', simple: true,
        help: 'فقط این پورت‌ها در اشتراک می‌آیند. پورتی که Cloudflare مسیر نمی‌دهد بی‌صدا خراب می‌شود.' },
      { path: 'httpsPorts', label: 'پورت‌های TLS در دسترس', kind: 'csv', placeholder: '443,2053,2083,2087,2096,8443' },
      { path: 'httpPorts', label: 'پورت‌های HTTP ساده', kind: 'csv', placeholder: '80,8080,8880,2052,2082,2086,2095' },
      { path: 'enableIPv6', label: 'ارائه آدرس‌های IPv6', kind: 'bool' },
      { path: 'enableTFO', label: 'TCP Fast Open', kind: 'bool' },
      { path: 'fingerprint', label: 'فینگرپرینت uTLS', kind: 'select', simple: true,
        options: ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random', 'randomized'],
        help: 'دست‌دادن TLS که کلاینت‌ها تقلید می‌کنند.' },
    ],
  },
  {
    id: 'cleanips',
    title: 'آی‌پی تمیز و فرانتینگ CDN',
    blurb: 'کلاینت‌ها به کدام آدرس‌های لبه‌ی Cloudflare وصل شوند. بزرگ‌ترین اهرم وقتی اپراتور آی‌پی‌های معمول را بسته.',
    fields: [
      { path: 'cleanIPs', label: 'آی‌پی‌های تمیز', kind: 'lines', placeholder: 'cf.090227.xyz\n104.16.0.1', simple: true,
        help: 'هر خط یک هاست یا host:port.' },
      { path: 'cleanIPRefresh', label: 'تازه‌سازی خودکار', kind: 'bool', simple: true,
        help: 'به‌صورت زمان‌بندی‌شده آی‌پی تازه می‌سازد.' },
      { path: 'cleanIPRandomCount', label: 'تعداد آی‌پی تصادفی در هر تازه‌سازی', kind: 'number', min: 0, max: 64,
        help: '۰ یعنی فقط از فهرست بالا استفاده کن.' },
      { path: 'cleanIPPerSub', label: 'حداکثر آی‌پی تمیز در هر به‌روزرسانی اشتراک', kind: 'number', min: 0, simple: true,
        help: '۰ یعنی همه. هر آی‌پی چند کانفیگ می‌سازد (پورت‌ها × پروتکل‌ها)، پس اشتراک بزرگی که برنامه‌ی موبایل را کند می‌کند ' +
          'با این کوچک می‌شود. آی‌پی‌های دستی همیشه هستند و اول می‌آیند؛ بقیه تا این تعداد از فهرست خودکار برداشته می‌شوند.' },
      { path: 'cleanIPRotate', label: 'چرخش آی‌پی‌ها', kind: 'select', options: ['daily', 'fetch', 'off'],
        help: 'فقط وقتی حداکثر بالا بیشتر از ۰ است. daily: هر کاربر هر روز (به وقت UTC) یک دسته‌ی ثابت و فردا دسته‌ی دیگر · ' +
          'fetch: در هر به‌روزرسانی یک دسته‌ی تازه، ولی کانفیگی که کاربر انتخاب کرده ممکن است با به‌روزرسانی برود · off: همیشه همان اولی‌ها.' },
      { path: 'cleanIPSources', label: 'منابع برای ادغام', kind: 'lines',
        help: 'فهرست‌های راه‌دور که در تازه‌سازی زمان‌بندی‌شده خوانده می‌شوند.' },
      { path: 'customCdnAddrs', label: 'آدرس‌های CDN سفارشی', kind: 'lines' },
      { path: 'customCdnHost', label: 'هاست CDN سفارشی', kind: 'text' },
      { path: 'customCdnSni', label: 'SNI سفارشی CDN', kind: 'text' },
      { path: 'externalSubs', label: 'اشتراک‌های خارجی', kind: 'lines',
        help: 'لینک‌های اشتراک دیگر که در این یکی ادغام می‌شوند تا یک لینک همه‌ی سرورها را داشته باشد.' },
    ],
  },
  {
    id: 'outbound',
    title: 'مسیر خروجی',
    blurb: 'کانفیگ چطور به مقصد می‌رسد. Cloudflare اتصال مستقیم به رنج‌های خودش را رد می‌کند؛ proxyIP و NAT64 برای همین‌اند.',
    fields: [
      { path: 'proxyIPMode', label: 'حالت Proxy IP', kind: 'select', options: ['off', 'proxyip', 'nat64'], simple: true,
        help: 'off مستقیم وصل می‌شود و به سایت‌های روی Cloudflare نمی‌رسد. برای باز شدن ChatGPT روی proxyip بگذار.' },
      { path: 'proxyIPs', label: 'رله‌های Proxy IP', kind: 'lines' },
      { path: 'nat64Prefixes', label: 'پیشوندهای NAT64', kind: 'lines' },
      { path: 'blockMailSubmission', label: 'بستن پورت‌های ایمیل ۴۶۵/۵۸۷', kind: 'bool',
        help: 'پورت ۲۵ و آدرس‌های داخلی (LAN و loopback) همیشه رد می‌شوند. روشن: اتصال به پورت‌های ارسال ایمیل ۴۶۵ و ۵۸۷ هم رد می‌شود تا از این Worker برای اسپم استفاده نشود و حساب Cloudflare به خطر نیفتد.' },
      { path: 'chainProxy', label: 'زنجیره پروکسی (URI)', kind: 'text',
        placeholder: 'vless://… | trojan://… | ss://… | socks5://… | http://… | tg://socks?…',
        help: 'ترافیک را از یک سرور بالادست ثابت خارج می‌کند، پس آی‌پی خروجی همانی است که تو انتخاب می‌کنی نه Cloudflare. لینک‌های پروکسی تلگرام (tg://socks و t.me/socks) و host:port خالی (SOCKS5) هم پذیرفته می‌شوند. رمز آن در نمایش تنظیمات پنهان می‌شود.' },
      { path: 'exitMode', label: 'خروج از پروکسی بالادست', kind: 'select', options: ['off', 'socks5', 'http'],
        help: 'روشن: خود Worker هر اتصال را از پروکسی SOCKS5 یا HTTP تو عبور می‌دهد، پس مقصد آی‌پی آن سرور را می‌بیند نه آی‌پی Cloudflare. اگر پروکسی در دسترس نباشد، اتصال با Proxy IP/NAT64 بالا امتحان می‌شود، مگر «فقط از پروکسی خروج» روشن باشد. فقط پروکسی خودت را بگذار.' },
      { path: 'exit', label: 'آدرس پروکسی خروج', kind: 'text',
        placeholder: 'socks5://user:pass@host:1080 | http://host:8080 | https://host:443 | tg://socks?… | host:port',
        help: 'مسیر Worker تا پروکسی SOCKS5 یا http:// رمزنگاری نمی‌شود (ترافیک داخلی مثل HTTPS همچنان رمزنگاری‌شده است)؛ https:// با TLS وصل می‌شود و اگر TLS برقرار نشود اتصال رد می‌شود. host:port خالی از نوع «خروج» بالا خوانده می‌شود. رمز در نمایش تنظیمات پنهان می‌شود.' },
      { path: 'exitStrict', label: 'فقط از پروکسی خروج', kind: 'bool',
        help: 'روشن: اگر پروکسی خروج در دسترس نباشد، اتصال قطع می‌شود و از مسیر Cloudflare یا NAT64 خارج نمی‌شود؛ پس مقصدها همیشه فقط آی‌پی خروج تو را می‌بینند. خاموش: برای وصل ماندن، از Proxy IP/NAT64 خارج می‌شود.' },
      { path: 'outboundHealthCron', label: 'تست دوره‌ای مسیر خروجی', kind: 'bool',
        help: 'هر ۶ ساعت رله‌های Proxy IP، پیشوندهای NAT64 و پروکسی خروج تست می‌شوند و آن‌هایی که جواب نمی‌دهند تا یک ساعت کنار گذاشته می‌شوند تا اتصال‌ها معطل‌شان نشوند. هر بار یک نوشتن در KV.' },
      { path: 'backend.enabled', label: 'حالت بک‌اند', kind: 'bool',
        help: 'به‌جای پایان‌دادن به تونل روی لبه، آن را به یک سرور VPS خودت تحویل می‌دهد.' },
      { path: 'backend.url', label: 'آدرس بک‌اند', kind: 'text', placeholder: 'https://node.example.com/forgeedge' },
      { path: 'backend.urls', label: 'سرورهای بک‌اند (هر خط یکی)', kind: 'lines',
        placeholder: 'wss://be1.example.com/forgeedge\nwss://be2.example.com/forgeedge',
        help: 'اگر پر باشد جای «آدرس بک‌اند» را می‌گیرد. هر کاربر به یک سرور ثابت وصل می‌شود و اگر آن سرور در دسترس نبود، به سرور بعدی می‌رود.' },
      { path: 'backend.strategy', label: 'روش انتخاب سرور', kind: 'select', options: ['sticky', 'ordered'],
        help: 'sticky: هر کاربر همیشه یک سرور (آی‌پی خروجی ثابت) و کاربران بین سرورها پخش می‌شوند. ordered: به ترتیب فهرست.' },
      { path: 'backend.timeoutMs', label: 'مهلت اتصال به هر سرور (میلی‌ثانیه)', kind: 'number', min: 500, max: 15000,
        help: 'بعد از این مدت سرور بعدی امتحان می‌شود.' },
      { path: 'backend.nativeRelay', label: 'رله‌ی بومی (سریع‌تر)', kind: 'bool',
        help: 'خود Cloudflare اتصال را به سرور وصل می‌کند و هر بسته از جاوااسکریپت رد نمی‌شود — سریع‌تر و با مصرف CPU نزدیک به صفر.' },
      { path: 'backend.token', label: 'توکن بک‌اند', kind: 'password' },
      { path: 'backend.fallbackToEdge', label: 'برگشت به لبه در صورت خطا', kind: 'bool',
        help: 'روشن: اگر هیچ سروری وصل نشد، اتصال از آی‌پی Cloudflare خارج می‌شود. خاموش: خروج فقط از سرورهای خودت.' },
    ],
  },
  {
    id: 'limits',
    title: 'محدودیت‌ها',
    blurb: 'سقف ترافیکی که روی لبه تمام می‌شود. حالت بک‌اند شمرده نمی‌شود.',
    fields: [
      { path: 'limits.enabled', label: 'اعمال محدودیت‌ها', kind: 'bool',
        help: 'خاموش یعنی همه‌چیز پذیرفته و هیچ‌چیز شمرده نمی‌شود.' },
      { path: 'limits.perIPConcurrent', label: 'اتصال هم‌زمان به‌ازای هر IP', kind: 'number', min: 0, max: 4096 },
      { path: 'limits.perIPNewPerMinute', label: 'اتصال جدید هر IP در دقیقه', kind: 'number', min: 0, max: 10000 },
      { path: 'limits.perUUIDConcurrent', label: 'اتصال هم‌زمان به‌ازای هر کاربر', kind: 'number', min: 0, max: 4096,
        help: 'پیش‌فرض برای کاربرهایی که سقف خودشان را ندارند. در هر نمونه‌ی Worker جدا شمرده می‌شود (تقریبی) و هرگز برای لینک مشترک.' },
      { path: 'limits.ingressMaxBytes', label: 'سقف صف ورودی هر اتصال (بایت)', kind: 'number', min: 1048576, max: 134217728,
        help: 'وقتی کاربر سریع‌تر از مقصد آپلود می‌کند، داده در حافظه صف می‌شود. از این بیشتر، اتصال با کد 1009 بسته می‌شود تا حافظه‌ی Worker پر نشود و بقیه‌ی کاربران قطع نشوند. حتی وقتی محدودیت‌ها خاموش است اعمال می‌شود.' },
      { path: 'limits.ingressMaxFrames', label: 'سقف تعداد فریم در صف ورودی', kind: 'number', min: 64, max: 65536,
        help: 'همان سقف، به تعداد فریم؛ برای سیلی از فریم‌های خیلی کوچک.' },
    ],
  },
  {
    id: 'accounts',
    title: 'کاربران و لینک مشترک',
    blurb: 'خود کاربرها در صفحه‌ی «کاربران» ساخته می‌شوند؛ این‌جا فقط رفتار کلی است.',
    fields: [
      { path: 'accounts.sharedAccess', label: 'لینک مشترک کار کند', kind: 'bool', caution: true,
        help: 'روشن: UUID و رمز خود Worker (لینک‌هایی که ربات می‌دهد) کنار کاربرها کار می‌کند، پس هرکس آن لینک را دارد وصل می‌شود ' +
          'و غیرفعال کردن یک کاربر جلوی او را نمی‌گیرد. خاموش: فقط کاربرها. تا کاربری نباشد، لینک مشترک همیشه کار می‌کند.' },
      { path: 'accounts.usageWriteBudget', label: 'سقف نوشتن مصرف در KV (در روز)', kind: 'number', min: 50, max: 800,
        help: 'از ۱۰۰۰ نوشتن رایگان روزانه‌ی حساب Cloudflare. بیشتر یعنی مصرف دقیق‌تر و زودتر؛ اگر چند Worker در یک حساب داری، بین‌شان تقسیم کن.' },
    ],
  },
  {
    id: 'obfuscation',
    title: 'مخفی‌سازی',
    blurb: 'کاری که کلاینت روی دست‌دادن خودش انجام می‌دهد. اینها در کانفیگ کلاینت می‌آیند؛ لبه انجامشان نمی‌دهد.',
    fields: [
      { path: 'fragment.enabled', label: 'فرگمنت TLS (عبور از DPI)', kind: 'bool', simple: true,
        help: 'دست‌دادن TLS را تکه‌تکه می‌کند تا DPI نتواند کامل تشخیصش دهد.' },
      { path: 'fragment.packets', label: 'پکت‌ها', kind: 'select', options: ['tlshello', '1-1', '1-2', '1-3', '1-5'] },
      { path: 'fragment.lengthMin', label: 'حداقل طول', kind: 'number', min: 0 },
      { path: 'fragment.lengthMax', label: 'حداکثر طول', kind: 'number', min: 0 },
      { path: 'fragment.delayMin', label: 'حداقل تأخیر (میلی‌ثانیه)', kind: 'number', min: 0 },
      { path: 'fragment.delayMax', label: 'حداکثر تأخیر (میلی‌ثانیه)', kind: 'number', min: 0 },
      { path: 'fragment.maxSplitMin', label: 'حداقل تقسیم', kind: 'number', min: 0 },
      { path: 'fragment.maxSplitMax', label: 'حداکثر تقسیم', kind: 'number', min: 0 },
      { path: 'subPattern', label: 'پترنیها (Patterniha) در اشتراک', kind: 'select', options: ['off', 'only', 'both'],
        help: 'off = کانفیگ معمولی · only = همه با پترنیها (fp=unsafe + cipher suites + finalmask) · both = هر دو کنار هم. ' +
          'پترنیها به هسته Xray نسخه 26.6.22 به بالا نیاز دارد (v2rayNG 2.2.6+). با ?patt=0 یا ?patt=1 در لینک هم قابل انتخاب است.' },
      { path: 'xhttp', label: 'کانفیگ XHTTP', kind: 'bool',
        help: 'کنار WebSocket، کانفیگ VLESS با انتقال XHTTP (stream-one) هم ساخته می‌شود — شبیه یک درخواست معمولی HTTP/2 است نه WebSocket. ' +
          'برای برنامه‌های مبتنی بر Xray (v2rayNG، v2rayN، Streisand)؛ sing-box و Clash آن را نادیده می‌گیرند.' },
      { path: 'enableECH', label: 'Encrypted Client Hello (ECH)', kind: 'bool',
        help: 'SNI را مخفی می‌کند. فقط کلاینت‌هایی که ECH دارند سود می‌برند.' },
      { path: 'echServerName', label: 'نام سرور ECH', kind: 'text' },
    ],
  },
  {
    id: 'dns',
    title: 'DNS',
    blurb: 'ریزالورهایی که در کانفیگ کلاینت نوشته می‌شوند، به‌علاوه‌ی بالادست DoH خود این Worker.',
    fields: [
      { path: 'remoteDNS', label: 'DNS راه‌دور', kind: 'text', placeholder: 'https://dns.google/dns-query' },
      { path: 'localDNS', label: 'DNS محلی', kind: 'text', placeholder: '8.8.8.8' },
      { path: 'antiSanctionDNS', label: 'DNS ضدتحریم', kind: 'text',
        help: 'برای دامنه‌هایی که ایران را می‌بندند، تا محلی ریزالو و خارج شوند.' },
      { path: 'dohUpstream', label: 'بالادست DoH', kind: 'text',
        help: 'سرور DoH خصوصی این Worker به کجا فوروارد کند.' },
      { path: 'fakeDNS', label: 'Fake DNS', kind: 'bool' },
    ],
  },
  {
    id: 'routing',
    title: 'قوانین مسیریابی',
    blurb: 'Bypass ترافیک را مستقیم خارج می‌کند به‌جای تونل. Block آن را می‌اندازد.',
    fields: [
      { path: 'routing.bypassLAN', label: 'رد کردن شبکه محلی (LAN)', kind: 'bool' },
      { path: 'routing.bypassIran', label: 'رد کردن سایت‌های ایران', kind: 'bool', simple: true,
        help: 'سایت‌های ایرانی مستقیم و بدون تونل باز شوند (سریع‌تر).' },
      { path: 'routing.bypassChina', label: 'رد کردن سایت‌های چین', kind: 'bool' },
      { path: 'routing.bypassRussia', label: 'رد کردن سایت‌های روسیه', kind: 'bool' },
      { path: 'routing.bypassSanctions', label: 'رد کردن سایت‌های تحریمی', kind: 'bool',
        help: 'سرویس‌هایی که ایران را می‌بندند باید محلی خارج شوند وگرنه رد می‌کنند.' },
      { path: 'routing.blockQUIC', label: 'بستن QUIC', kind: 'bool',
        help: 'کلاینت‌ها را روی TCP مجبور می‌کند. جایی که UDP کند است مفید است؛ به قیمت از دست‌دادن HTTP/3.' },
      { path: 'routing.blockAds', label: 'بستن تبلیغات', kind: 'bool' },
      { path: 'routing.blockMalware', label: 'بستن بدافزار', kind: 'bool' },
      { path: 'routing.blockPhishing', label: 'بستن فیشینگ', kind: 'bool' },
      { path: 'routing.blockCryptominers', label: 'بستن ماینرها', kind: 'bool' },
      { path: 'routing.blockPorn', label: 'بستن سایت‌های بزرگسال', kind: 'bool' },
      { path: 'routing.customBypassRules', label: 'رد کردن سفارشی', kind: 'lines' },
      { path: 'routing.customBypassSanctionRules', label: 'رد کردن تحریمی سفارشی', kind: 'lines' },
      { path: 'routing.customBlockRules', label: 'بستن سفارشی', kind: 'lines' },
    ],
  },
  {
    id: 'warp',
    title: 'WARP',
    blurb: 'WARP کلادفلر به‌صورت نودهای WireGuard و AmneziaWG. حساب‌ها بیرون از لبه ثبت می‌شوند.',
    fields: [
      { path: 'warp.endpoints', label: 'اندپوینت‌ها', kind: 'lines' },
      { path: 'warp.remoteDNS', label: 'DNS مربوط به WARP', kind: 'text' },
      { path: 'warp.reservedBytes', label: 'ارسال بایت‌های reserved', kind: 'bool',
        help: 'بدون آنها Cloudflare نشست را می‌اندازد.' },
      { path: 'warp.bestPingInterval', label: 'فاصله best-ping (ثانیه)', kind: 'number', min: 10, max: 3600 },
      { path: 'warp.amneziaNoiseCount', label: 'تعداد نویز Amnezia', kind: 'number', min: 0 },
      { path: 'warp.amneziaNoiseSizeMin', label: 'حداقل اندازه نویز Amnezia', kind: 'number', min: 0 },
      { path: 'warp.amneziaNoiseSizeMax', label: 'حداکثر اندازه نویز Amnezia', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseMode', label: 'حالت نویز Knocker', kind: 'text' },
      { path: 'warp.knockerNoiseCountMin', label: 'حداقل تعداد Knocker', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseCountMax', label: 'حداکثر تعداد Knocker', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseSizeMin', label: 'حداقل اندازه Knocker', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseSizeMax', label: 'حداکثر اندازه Knocker', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseDelayMin', label: 'حداقل تأخیر Knocker', kind: 'number', min: 0 },
      { path: 'warp.knockerNoiseDelayMax', label: 'حداکثر تأخیر Knocker', kind: 'number', min: 0 },
    ],
  },
  {
    id: 'subscription',
    title: 'اشتراک',
    blurb: 'اینکه نودها چطور نام‌گذاری می‌شوند و فید اصلی از کجا می‌آید.',
    fields: [
      { path: 'subTitle', label: 'نام اشتراک', kind: 'text', simple: true,
        help: 'اسمی که کاربر توی برنامه‌اش می‌بیند.' },
      { path: 'remarkStyle', label: 'سبک نام‌گذاری', kind: 'select', options: ['fancy', 'plain'] },
      { path: 'remarkPrefix', label: 'پیشوند نام', kind: 'text', placeholder: 'ForgeEdge' },
      { path: 'bestPingInterval', label: 'فاصله best-ping (ثانیه)', kind: 'number', min: 10, max: 3600,
        help: 'هر چند وقت کلاینت گروه انتخاب‌خودکار را دوباره تست کند.' },
      { path: 'feedPullURL', label: 'آدرس دریافت فید', kind: 'text',
        help: 'سرور ForgePanel که این Worker فهرست نودهایش را از آن می‌گیرد.' },
      { path: 'feedPullToken', label: 'توکن دریافت فید', kind: 'password' },
    ],
  },
  {
    id: 'panel',
    title: 'پنل',
    blurb: 'همین صفحه‌ی مدیریت، و چیزی که یک بازدیدکننده‌ی ناشناس می‌بیند.',
    fields: [
      { path: 'fallbackHost', label: 'هاست جایگزین', kind: 'text', placeholder: 'example.com',
        help: 'برای هر مسیر ناشناخته سرو می‌شود تا اسکنر یک سایت واقعی ببیند نه یک پروکسی.' },
      { path: 'logLevel', label: 'سطح لاگ', kind: 'select', options: ['none', 'warning', 'error', 'info', 'debug'] },
      { path: 'telegramBotToken', label: 'توکن ربات تلگرام', kind: 'password' },
      { path: 'telegramUserID', label: 'آی‌دی عددی تلگرام', kind: 'text' },
      { path: 'autoUpdateCheck', label: 'بررسی به‌روزرسانی', kind: 'bool' },
      { path: 'updateRepo', label: 'مخزن به‌روزرسانی', kind: 'text' },
    ],
  },
] as const;

/** Every path the form binds, for the drift test and for the save path. */
export function allPaths(): string[] {
  return GROUPS.flatMap((g) => g.fields.map((f) => f.path));
}
