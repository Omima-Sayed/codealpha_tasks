# شرح مشروع السنيفر بالكود

الملف ده شرح للمشروع كله بالعامية المصرية، قسم قسم، عشان تقدري تشرحي الكود في التسليم أو في أي مقابلة.
كل حاجة مكتوبة هنا موجودة فعلاً في `sniffer.py`، مفيش حاجة نظرية زيادة.

---

## 1. المشروع بيعمل إيه؟

البرنامج بيقعد على كارت الشبكة بتاعك، يقرا كل باكت بيمر، ويفك الباكت طبقة طبقة:
الإيثرنت، الآي بي، الترانسبورت (TCP أو UDP)، وأحياناً DNS أو HTTP. وبعدين يطبعهم بشكل مفهوم،
وفي الآخر يطبع ملخص: كام باكت اتقرا، وكام واحد منهم TCP وكام UDP وكام ICMP.

نقطة مهمة: البرنامج **مش بيفك تشفير**. أغلب الترافيك اليومين دول HTTPS، فهتشوفي المصافحة
(handshake) والبايتات المشفرة، مش الصفحة نفسها.

---

## 2. ليه Scapy؟

- Scapy بيقرا الباكت ويفك كل الطبقات لوحده، فمش محتاجة تكتبي parser لكل بروتوكول.
- بتقدري تسألي الباكت: `haslayer(TCP)`، `pkt[IP].src`، `pkt[TCP].flags`، فالكود بيبقى قصير ومقروء.
- بيشتغل على ويندوز ولينكس وماك، ونفس المكتبة بتقدر تولّد باكتات وتقرا ملفات pcap.

البديل إنك تستخدمي raw socket من غير مكتبة، وده معناه إنك تفكي هيدرات الإيثرنت والآي بي
بايت بايت بنفسك، وممكن تغلطي في حدود الحقول. لسه ممكن تعمليها كده، بس Scapy أسرع وأوضح
لحد ما تحتاجي حاجة مخصصة جداً.

---

## 3. أول جزء في الملف: الاستيراد

```python
try:
    from scapy.all import (ARP, DNS, DNSQR, DNSRR, ICMP, IP, IPv6, TCP, UDP,
                           Ether, Raw, conf, get_if_list, sniff, wrpcap)
    from scapy.error import Scapy_Exception
except ImportError:
    sys.exit("scapy is not installed. Install it with:  pip install -r requirements.txt")
```

- الاستيراد كله جوّه `try` عشان لو حد شغّل الملف من غير ما ينزّل Scapy، يشوف رسالة مفهومة
  تقول له يعمل إيه، بدل traceback طويل.
- `Raw` هو الطبقة اللي Scapy بيحط فيها البايتات الخام (البايلود) اللي جوه TCP أو UDP.
- `conf` فيه إعدادات Scapy، ومنه `conf.iface` يعني "كارت الشبكة الافتراضي".
- `wrpcap` بتكتب الباكتات في ملف `.pcap`.

---

## 4. الجداول (lookup tables)

```python
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", ...}
TCP_FLAGS = (("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"), ("A", "ACK"), ...)
ICMP_TYPES = {0: "echo reply", 3: "destination unreachable", 8: "echo request", ...}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 28: "AAAA", ...}
```

هيدر الآي بي فيه رقم البروتوكول (6 يعني TCP، 17 يعني UDP)، والـ TCP فيه حقل flags بيتخزن
كـ بت واحدة لكل فلاج، والـ ICMP فيه رقم type. الأرقام دي صعبة على القارئ، فبنحوّلها لأسماء.

Scapy بيدي فلاجز الـ TCP كحروف صغيرة ملزوقة، مثلاً `SA` يعني SYN و ACK. دالة
`format_tcp_flags()` بتلف على الجدول وتطلع `SYN,ACK`. الجدول tuple مش dict عشان الترتيب
مهم: عايزين الناتج يطلع دايماً بنفس الشكل.

---

## 5. دوال التنسيق الصغيرة

```python
def layer_line(label, text):
    return f"  {label:<10} {text}"
```

بتطبع كل طبقة في سطر، والاسم متظبط على عمود ثابت 10 حروف، فالطباعة بتبقى مترتبة.

```python
def clean_payload(data, limit=PREVIEW_CHARS):
    text = data.decode("utf-8", errors="replace")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    return text[:limit] + ("..." if len(text) > limit else "")
```

البايلود ممكن يكون فيه newlines أو بايتات مش نص. لو طبعناه زي ما هو، الشكل بيبوظ.
فبنجيب النص، نحوّل أي حاجة مش قابلة للطباعة لمسافة، نضغط المسافات الزيادة، ونقصّ على
طول معين. `errors="replace"` معناها إن البايت اللي مش UTF-8 صحيح يتحول لعلامة بدل ما
الكود يرمي exception.

```python
def is_mostly_printable(data, threshold=0.85):
    printable = sum(1 for byte in data if 32 <= byte < 127 or byte in (9, 10, 13))
    return printable / len(data) >= threshold
```

قبل ما نطبع بايلود كنص، بنشوف نسبة البايتات القابلة للطباعة. لو 85% أو أكتر يبقى ده نص
(زي طلب HTTP)، لو أقل يبقى بيانات ثنائية ومش منطقي نطبعها كنص.

```python
def hex_dump(data, limit=HEXDUMP_BYTES):
    for offset in range(0, min(len(data), limit), 16):
        ...
```

ده الـ hex dump اللي بيظهر مع `-v`. بنمشي 16 بايت في السطر، ونطبع الـ offset، وبعدين
البايتات بالهيكس، وبعدين نفس البايتات كحروف عشان تشوفي النص وسط البيانات.

```python
def payload_bytes(pkt):
    return bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
```

دالة واحدة بترجع البايلود أو "فاضي"، عشان منكررش نفس الشرط في كل مكان.

---

## 6. DNS

```python
def dns_records(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    records = []
    record = value
    while record is not None and hasattr(record, "rrname"):
        records.append(record)
        following = record.payload
        record = following if isinstance(following, DNSRR) else None
    return records
```

الحكاية هنا: Scapy 2.8 بيرجّع `dns.qd` و `dns.an` كـ list، والنسخ القديمة بترجّع سجل واحد
وكل سجل مربوط باللي بعده في `.payload`. الدالة دي بتوحّد الشكلين لليست واحدة. من غيرها،
الطباعة كانت بتطلع "no question section" على نسخة Scapy الحديثة، وده بالظبط اللي حصل
وأنا بختبر، وصلّحته.

```python
def describe_dns(pkt):
    dns = pkt[DNS]
    questions = dns_records(dns.qd)
    ... qname = question.qname.decode(...).rstrip(".")
    if dns.qr == 0:
        return [layer_line("DNS", f"{asked}  (query)")]
    ... rcode, ancount, first answers
```

- `qr` معناها query/response: صفر يعني سؤال، واحد يعني رد. الفرق ده هو اللي بيحدد شكل الطباعة.
- `qname` جاي كـ bytes زي `b'example.com.'`، فبنحوّله نص ونشيل النقطة اللي في الآخر.
- `qtype` بنترجمه من الجدول: 1 يعني A، 28 يعني AAAA.
- في الرد بنطبع `rcode` (صفر يعني نجح) وعدد الإجابات، وأول 4 سجلات بالشكل
  `example.com A 93.184.216.34`.

الـ DNS مهم في التحليل الأمني: منه بتعرفي الجهاز بيكلم مين، والـ DNS tunneling بيبان
كطلبات كتير لأسماء طويلة غريبة.

---

## 7. ICMP

```python
def describe_icmp(pkt):
    icmp = pkt[ICMP]
    name = ICMP_TYPES.get(icmp.type, "unknown type")
    return [layer_line("ICMP", f"{name} (type={icmp.type} code={icmp.code})")]
```

الـ ICMP هو بروتوكول الرسائل والأخطاء: `ping` هو type 8 (echo request) والرد type 0.
`destination unreachable` نوعه 3، وده بيظهر لما حد يحاول يوصل لجهاز مش موجود.

---

## 8. القلب: `describe_packet`

```python
def describe_packet(pkt, verbose=False):
    lines = []
    if pkt.haslayer(Ether):
        ... src -> dst, type=0x0800
    if pkt.haslayer(ARP):
        ... request/reply, who has X? tell Y
        return lines          # مهم: نرجع هنا
    if pkt.haslayer(IP):
        ... src, dst, proto, ttl, len
    elif pkt.haslayer(IPv6):
        ... src, dst, next header, hlim
    if pkt.haslayer(TCP):
        ... ports, flags, seq, ack, win
    elif pkt.haslayer(UDP):
        ... ports, len
    if pkt.haslayer(ICMP):
        lines.extend(describe_icmp(pkt))
    elif pkt.haslayer(IPv6) and pkt[IPv6].nh == 58:
        ... ICMPv6 type/code
    if pkt.haslayer(DNS):
        lines.extend(describe_dns(pkt))
    elif looks_like_http(pkt):
        lines.append(layer_line("HTTP", clean_payload(payload_bytes(pkt))))
    elif pkt.haslayer(Raw):
        ...
    if verbose:
        ... hex dump
    return lines
```

نقط تستاهل تركيز في الشرح:

1. **الترتيب هو اللي بيعمل الشكل.** بنطلع من تحت لفوق: إيثرنت، آي بي، ترانسبورت، بعدين
   التطبيق. ده نفس ترتيب الطبقات في الشبكة.
2. **ARP بيرجع فوراً.** الـ ARP مش فوقه آي بي، فلو كملنا هنحاول نقرا `pkt[IP]` وهو مش موجود.
3. **`elif` بين IP و IPv6.** الباكت يا إما IPv4 يا إما IPv6، مش الاتنين.
4. **الـ HTTP جاي قبل البايلود العام.** لو مش HTTP، بنشوف لو البايلود نص ونطبعه، ولو ثنائي
   نسيبه إلا في `-v`.
5. **`looks_like_http()`** بتقرر بالبورت (80، 8080، 8000، 8888) أو بأول بايتات البايلود
   (`GET `، `POST `، `HTTP/1.`). البورت لوحده مش كفاية، لأن HTTP بيشتغل على بورتات تانية كتير.

```python
def looks_like_http(pkt):
    if not pkt.haslayer(TCP):
        return False
    data = payload_bytes(pkt)
    if not data:
        return False
    if tcp.sport in HTTP_PORTS or tcp.dport in HTTP_PORTS:
        return True
    return data.startswith(HTTP_STARTS)
```

---

## 9. الملخص

```python
def packet_label(pkt):
    if pkt.haslayer(ARP):  return "ARP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(TCP):  return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(IPv6): return "IPv6 other"
    if pkt.haslayer(IP):   return "IP other"
    return "other"
```

دالة واحدة بترجع اسم واحد لكل باكت، والـ `Counter` بيعد. الترتيب مقصود: باكت TCP جوه IPv6
بيتحسب TCP مش IPv6، عشان التحليل يبقى على البروتوكول اللي يهم.

```python
def summary_line(pkt):
    ... "192.168.1.23 -> 93.184.216.34 | TCP 51234->80 [PSH,ACK] 135B"
```

دي سطر واحد لكل باكت، وهي اللي بتستخدمها وضع `-q`. بتبدأ بالعنوانين عشان تتابعي المحادثة
بعينك، وبعدين البروتوكول والبورتس والفلاجز وحجم البايلود.

---

## 10. الكلاس `Sniffer`

```python
class Sniffer:
    def __init__(self, mode="normal"):
        self.mode = mode
        self.total = 0
        self.byte_count = 0
        self.counts = Counter()

    def handle(self, pkt):
        self.total += 1
        self.byte_count += len(pkt)
        self.counts[packet_label(pkt)] += 1
        stamp = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S")
        ...
```

- الكلاس بيحمل الحالة (العدادات والوضع)، فالـ `main()` بيبقى نضيف.
- `pkt.time` موجود في كل باكت، سواء جاي من الشبكة أو من ملف pcap، فبنستخدمه بدل ساعة
  الجهاز. لو قريتي ملف قديم، الطبع هيوريك توقيت التسجيل الأصلي، وده الصح في التحليل.
- `handle()` هي الدالة اللي بنمررها لـ Scapy باسم `prn`، يعني Scapy بينداها مع كل باكت.
- `print_summary()` بتطبع الإجمالي وكام باكت من كل بروتوكول، مرتّبين من الأكتر للأقل
  باستخدام `most_common()`.

---

## 11. الـ argparse

```python
parser.add_argument("-i", "--interface", ...)
parser.add_argument("-r", "--read", ...)
parser.add_argument("-c", "--count", type=int, default=0, ...)
parser.add_argument("-f", "--filter", ...)
parser.add_argument("-o", "--save-pcap", ...)
parser.add_argument("-q", "--quiet", action="store_true", ...)
parser.add_argument("-v", "--verbose", action="store_true", ...)
parser.add_argument("-L", "--list-interfaces", action="store_true", ...)
```

`argparse` بيعمل `--help` تلقائي، وبيتحقق من نوع القيم. وفيه تحقق يدوي بعد كده:

```python
if args.count < 0:
    parser.error("--count cannot be negative")
if args.quiet and args.verbose:
    parser.error("-q/--quiet and -v/--verbose cannot be used together")
if args.read and args.interface:
    parser.error("-i/--interface is only for live capture, not with -r/--read")
```

`parser.error` بيطبع الرسالة ويخرج بكود 2، وده السلوك المتوقع في الأدوات السطرية.

---

## 12. `main()` والـ sniff

```python
sniff(
    iface=args.interface,
    count=args.count,
    filter=args.filter,
    prn=handle,
    store=False,
    offline=args.read,
    chainCC=True,
)
```

- `iface` الكارت، و `offline` ملف pcap لو موجود. نفس الدالة بتعمل الحالتين.
- `prn=handle` الدالة اللي بتتنادى على كل باكت.
- `store=False` يعني Scapy مش هيجمع الباكتات في الذاكرة. لو خزّنهم، كاميرا على ترافيك
  كتير تملأ الـ RAM في دقايق. احنا بنخزن بس لما المستخدم يطلب `-o`.
- `count=0` يعني مفيش حد أقصى، تفضل شغالة لحد Ctrl-C.
- `filter` فلتر BPF بيتنفذ جوه الكيرنل، يعني الباكت اللي مش مطابق مبيوصلش لبايثون أصلاً.
  ده بيوفر معالجة وبيقلل الفوضى.
- `chainCC=True`: من غيرها Scapy بيمسك الـ `KeyboardInterrupt` جوه `sniff()` وبيرجع
  بهدوء، فبرنامجنا ميعرفش إن المستخدم وقّفه. بالفلاج دي الاستثناء بيطلع لنا، وبنطبع
  `[stopped by Ctrl-C]` وبعدها الملخص، والخروج بكود 0.

معالجة الأخطاء:

```python
except KeyboardInterrupt:      # المستخدم وقّف بنفسه، مش خطأ
except PermissionError:        # مش روت، رسالة تقول استخدم sudo
except ImportError:            # libpcap مش موجود، فالفلتر مش هيشتغل
except Scapy_Exception:        # فلتر غلط أو مشكلة من Scapy
except OSError:                # ملف مش موجود أو مشكلة قراءة/كتابة
```

كل واحدة ليها رسالة مختلفة، وكلهم بيرجعوا كود 2 ما عدا الـ Ctrl-C (كود 0)، لأن
الإيقاف اليدوي مش فشل.

---

## 13. حاجات لازم تعرفيها بصراحة (Limitations)

- **مفيش فك تشفير.** HTTPS و TLS بيظهروا كبايتات مش مفهومة. الـ HTTP preview بيشتغل على
  HTTP العادي بس.
- **مفيش تجميع للـ TCP stream.** كل باكت لوحده، فالصفحة الطويلة بتظهر كأجزاء.
- **مش كل البروتوكولات مدعومة.** أي حاجة مش معروفة بتتحسب `IP other` وبيتطبع هيدر الآي بي بس.
- **IPv6 بشكل بسيط.** الـ extension headers مش بتتفك.
- **مفيش packet loss stats.** الأرقام بتاعتنا هي اللي البرنامج شافها، مش دليل إن الكيرنل
  مدرّبش حاجة.
- **السنيفر نفسه مش IDS.** هو بيوري، مش بيقرر إن ده هجوم. القرار لسه على المحلل.

---

## 14. أسئلة متوقعة في المقابلة وإجاباتها

**1) إيه الفرق بين sniffer و IDS؟**
السنيفر أداة بتقرا الباكتات وتعرضها، من غير حكم. الـ IDS نظام بيراقب الترافيك ويقارنه
بقواعد أو سلوك معروف ويطلّع تنبيهات. السنيفر هو العين، الـ IDS هو اللي بيحكم. في العادة
الـ IDS بيستخدم تقنيات زي الـ sniffing جواها (زي Suricata اللي بيعتمد على libpcap).

**2) ليه محتاج root أو Administrator؟**
لأن فتح raw socket بيسمح بقراءة كل الباكتات اللي على الكارت، مش بس اللي ليك. ده صلاحية
خطيرة، فنظام التشغيل بيحصرها على الروت (أو `CAP_NET_RAW` في لينكس).

**3) إيه هو promiscuous mode؟**
وضع في كارت الشبكة بيخليه يستقبل كل الإطارات اللي على السويتش/الوسط، مش بس اللي عنوانه
موجّه له. على سويتش حديث مش هتشوفي ترافيك غيرك إلا لو في mirroring على البورت أو ARP
spoofing، لأن السويتش نفسه مبعتش ليك حاجة.

**4) إيه اللي بيحصل في الـ TCP three-way handshake، وإزاي تشوفيه في الـ capture؟**
SYN من العميل، SYN-ACK من السيرفر، ACK من العميل. في الطباعة عندك بتشوفي
`flags=SYN` ثم `flags=SYN,ACK` ثم `flags=ACK`، وكل واحد برقم seq و ack متزايد.

**5) إيه وظيفة الـ TTL؟**
عدّاد بيقل بواحد مع كل راوتر. لما يوصل صفر، الراوتر بيرمي الباكت ويرجع ICMP time exceeded.
وظيفته منع الباكتات إنها تلف في الشبكة للأبد. كمان منه بنستنتج عدد الراوترات في الطريق
(64 ناقص الـ TTL اللي شفتيه).

**6) إيه الفرق بين TCP و UDP، وأثر ده على التحليل؟**
TCP موثوق وفيه ترتيب وتهيئة اتصال وإعادة إرسال، فبتشوفي handshake وأرقام seq. UDP مبعتش
تأكيد ولا ترتيب، أسرع وأخف، ومستخدم في DNS و DHCP و VoIP و QUIC. في التحليل UDP معناه
إن مفيش ضمان وصول، وإن الرد لازم يتعرف من البورتس ومحتوى الرسالة.

**7) ليه مش بتشوفي محتوى المواقع في الـ capture؟**
لأن HTTPS مشفّر بـ TLS، والمفتاح عند العميل والسيرفر بس. السنيفر بيشوف المصافحة
(ClientHello وفيه اسم السيرفر SNI) والبايتات المشفرة. عشان تشوفي المحتوى لازم تفك تشفير
بشكل مقصود، زي mitmproxy مع شهادة موثوقة على جهازك أنت، وده مسموح بس على ترافيكك.

**8) إيه هو BPF filter، وليه أحسن من إنك تفلتري في بايثون؟**
BPF لغة فلترة بتتحول لكود بيتنفذ جوه الكيرنل، فالباكت اللي مش مطابق مبيتبعتش للتطبيق
أصلاً. يعني معالجة أقل، وذاكرة أقل، ومش هتفقدي باكتات وانت مشغولة في بايثون.

**9) إيه الفرق بين pcap و pcapng؟**
pcap صيغة قديمة وبسيطة: باكت ووقت وبيانات، مع نوع link layer واحد. pcapng أحدث وفيها
أكتر من واجهة في نفس الملف، وتعليقات، ومعلومات إضافية عن الكارت. Wireshark بيقرا الاتنين.

**10) إزاي تعرفي من capture إن في port scan؟**
SYN كتير من نفس المصدر لبورتات مختلفة على نفس الهدف، وكل واحد بيرجع RST أو مفيش رد.
لو SYN-ACK رجع، يبقى البورت مفتوح. النمط (مصدر واحد، بورتات كتير، وقت قصير) هو الدليل،
مش باكت واحد.

**11) ليه `store=False` في `sniff`؟**
عشان مفيش داعي نخزن كل باكت في الذاكرة ونحن بنطبع ونعد في اللحظة. التخزين بيخلي
الذاكرة تكبر مع طول التشغيل، وممكن يوقف الجهاز في كاميرا طويلة.

**12) لو حبيتي تضيفي تنبيه بسيط، هتعمليه إزاي؟**
مثلاً ARP spoofing: أراقب ردود ARP اللي بتقول إن عنوان IP معروف بقى له MAC مختلف عن اللي
شافه قبل كده. برنامجنا بيطبع `ARP reply` وبيوري الـ IP والـ MAC، فالمقارنة بسيطة: قاموس
`ip -> mac`، وأي تغيير يطلع تحذير. ده امتداد طبيعي للمشروع.

---

## 15. إزاي تجربي المشروع بنفسك

```bash
pip install -r requirements.txt

# من غير روت، على ملف جاهز
python3 sniffer.py -r sample_capture.pcap

# نفس الملف بس سطر لكل باكت
python3 sniffer.py -r sample_capture.pcap -q

# من غير روت، على اللوكال هوست (لينكس)
sudo python3 sniffer.py -i lo -c 10

# ترافيك ويب بس
sudo python3 sniffer.py -i wlan0 -f 'tcp port 80'

# DNS بس
sudo python3 sniffer.py -i wlan0 -f 'udp port 53' -q
```

لو ظهرت رسالة `Cannot open the capture device` يبقى نسيتي `sudo`.
ولو ظهرت `libpcap is not available` مع `-f`، يبقى لازم تنزّلي libpcap (لينكس) أو Npcap (ويندوز).

---

## 16. الجملة اللي تقوليها في التسليم

"البرنامج بيعمل capture على كارت الشبكة بـ Scapy، وبيفك كل باكت طبقة طبقة (Ethernet, IP,
TCP/UDP, ICMP, ARP) وبيطبع ملخص مقروء مع preview لـ HTTP و DNS، وبيطلع إحصائيات لكل
بروتوكول في الآخر. فيه خيارات للكارت وعدد الباكتات وفلتر BPF ووضع هادي ووضع مفصّل،
وبيقرا ملفات pcap كمان، وبيتعامل مع Ctrl-C بشكل نظيف."
