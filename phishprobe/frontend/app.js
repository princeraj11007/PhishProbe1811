(() => {
  "use strict";

  const API = "";
  const HISTORY_KEY = "phishprobe_history_v2";
  const LANG_KEY = "phishprobe_lang";
  const HISTORY_LIMIT = 50;
  const ARC_LENGTH = 283;

  const $ = (id) => document.getElementById(id);
  const form = $("scanForm");
  const input = $("urlInput");
  const scanBtn = $("scanBtn");
  const scanLabel = $("scanLabel");
  const errorBox = $("errorBox");
  const resultSection = $("resultSection");
  const langSelect = $("langSelect");
  const optionsMenu = $("optionsMenu");
  const qrScanBtn = $("qrScanBtn");
  const ocrUploadBtn = $("ocrUploadBtn");
  const ocrFileInput = $("ocrFileInput");
  const toolStatus = $("toolStatus");
  const qrPanel = $("qrPanel");
  const qrCloseBtn = $("qrCloseBtn");
  const qrVideo = $("qrVideo");
  const qrCanvas = $("qrCanvas");

  const LEVELS = ["phishing", "suspicious", "legitimate"];
  const LEVEL_COLOR = {
    phishing: "var(--phish)",
    suspicious: "var(--warn)",
    legitimate: "var(--safe)",
  };

  const I18N = {
    en: {
      html_lang: "en",
      nav_scanner: "Scanner",
      nav_session: "Session",
      nav_insights: "Model insights",
      options_btn: "Options",
      option_language: "Language",
      model_pill: "Random Forest + live inspection",
      hero_eyebrow: "URL risk screening",
      hero_title: "Check the link<br /><span>before you trust it.</span>",
      hero_copy:
        "Paste a web address, or drop in a whole message — only the first link in it is checked. PhishProbe scores four things: the URL's structure, the domain's reputation, how the site actually behaves when fetched, and how many third-party trackers the page pulls in.",
      input_sr: "Website URL or message containing a link",
      input_placeholder:
        "https://example.com/login — or paste a message containing a link",
      scan_btn: "Analyze URL",
      scan_loading: "Fetching site…",
      meta_1: "Pasted text is ignored — only the first link is analyzed.",
      meta_2: "The page is fetched once to count trackers.",
      meta_3: "No credentials are ever submitted.",
      meta_4: "Screening signal, not a safety guarantee.",
      verdict_eyebrow: "Verdict",
      gauge_title: "Risk score",
      risk_score_label: "risk score",
      site_heading: "Live site inspection",
      trackers_found: "Trackers found",
      th_vendor: "Vendor",
      th_category: "Category",
      th_domain: "Domain",
      th_refs: "Refs",
      tracker_empty: "No known trackers in the page source.",
      breakdown_heading: "How the score was built",
      breakdown_sub: "Signed points: positive raises risk, negative lowers it.",
      reasons_note: "Signals that pushed the score up:",
      model_heading: "URL structure model",
      inspect_features: "Inspect all 15 model inputs",
      th_feature: "Feature",
      th_value: "Value",
      session_eyebrow: "This session",
      session_heading: "Session analytics",
      session_sub:
        "Hostnames only, kept in this browser tab. Full URLs are never stored.",
      clear_history: "Clear history",
      stat_analyzed: "URLs analyzed",
      stat_phishing: "Likely phishing",
      stat_avg: "Average score",
      verdict_mix: "Verdict mix",
      legend_phishing: "Phishing",
      legend_suspicious: "Suspicious",
      legend_legitimate: "Legitimate",
      chart_empty: "Run an analysis to see the mix here.",
      recent_scans: "Recent scans",
      th_time: "Time",
      th_host: "Host",
      th_verdict: "Verdict",
      th_score: "Score",
      history_empty: "No scans yet in this session.",
      insights_eyebrow: "Model card",
      insights_heading: "Model insights",
      insights_sub:
        'Holdout numbers below are measured locally on a fixed 80/20 split of <span id="datasetRows">10,000</span> labelled URLs, for the URL-structure model alone.',
      showcase_heading: "Showcase figures from the original research",
      showcase_sub:
        "Reported separately from the checked-in model; they describe the original study, not this run.",
      holdout_heading: "Random Forest holdout performance",
      metric_accuracy: "Accuracy",
      metric_precision: "Precision",
      metric_recall: "Recall",
      metric_f1: "F1 score",
      matrix_heading: "Confusion matrix",
      pred_legit: "Pred. legitimate",
      pred_phish: "Pred. phishing",
      actual_legit: "Actual legitimate",
      actual_phish: "Actual phishing",
      matrix_note: "Rows are actual labels; columns are predictions.",
      balance_heading: "Class balance",
      top_signals: "Top signals",
      limits_heading: "How the verdict is decided",
      limit_1:
        "Below 40% risk: likely legitimate. 40–59%: suspicious. 60% and above: likely phishing.",
      limit_2:
        "The URL-structure model contributes at most 25 points. Domain reputation, live behaviour and tracker load carry the rest.",
      limit_3:
        "Only the page's HTML is fetched — scripts that inject trackers after load are not counted.",
      limit_4:
        "Tracking means tracking: a tracker-heavy page raises the score, but many legitimate sites are tracker-heavy, so tracker count alone is weighted modestly.",
      limit_5:
        'Sites that block automated requests report "not fetched" and are scored without live signals.',
      limit_6:
        "This is a screening tool, not a guarantee. A brand-new phishing page on a clean domain can still pass.",
      footer_1: "PhishProbe lookalike · URL structure + live tracker inspection",
      footer_2: "Educational demo · Fetches one page, never submits forms",
      level_phishing: "Likely phishing",
      level_suspicious: "Suspicious",
      level_legitimate: "Likely legitimate",
      note_phishing:
        "Multiple signals point at fraud. Do not enter credentials or payment details here.",
      note_suspicious:
        "Something about this link is off. Verify the domain before you type anything sensitive.",
      note_legitimate:
        "No strong red flag was found. That is evidence, not proof — confirm the domain anyway.",
      err_empty: "Paste a URL or a message that contains one.",
      err_server: "The server could not process that URL.",
      holdout_note: (n) =>
        `Evaluated on ${n} held-out URLs from a fixed random_state=42 split.`,
      fact_http_status: "HTTP status",
      fact_https: "HTTPS",
      fact_https_valid: "Valid certificate",
      fact_https_yes: "Yes",
      fact_https_no: "No",
      fact_live_status: "Live status",
      fact_not_reached: "Not reached",
      fact_redirects: "Redirects",
      fact_none: "None",
      fact_hop: (n) => `${n} hop${n > 1 ? "s" : ""}`,
      fact_third_party: "Third-party domains",
      fact_cookies: "Tracking cookies",
      fact_scripts: "Scripts",
      fact_page_title: "Page title",
      site_err: (e) =>
        `Not reached: ${e}. The verdict uses structure and reputation only.`,
      site_note_redirect: (ms, hops, host) =>
        `Fetched ${ms} ms after ${hops} redirect(s); final host: ${host}.`,
      site_note_ok: (ms) =>
        `Fetched in ${ms} ms. Trackers below are referenced by the page source.`,
      site_note_fail:
        "The page could not be fetched, so no live signals are available.",
      inline_script: "inline script",
      cookies_set: (names) => `Tracking cookies set on load: ${names}.`,
      cookies_none: "No visitor-tracking cookies were set on load.",
      pts: "pts",
      fact_fetched: (s) => `Fetched · HTTP ${s}`,
      fact_not_fetched: "Site not fetched",
      fact_trackers_summary: (t, d) =>
        `${t} trackers · ${d} third-party domains`,
      fact_model_alone: (p) => `Model alone: ${p}%`,
      result_hint:
        "Score = baseline + URL structure + domain reputation + live behaviour + tracker load. 40% = suspicious, 60% = likely phishing.",
      lexical_note: (p) =>
        `The 15-feature model gives ${p}% on the URL text alone; that contributes 25 points at most and cannot decide the verdict by itself.`,
      reason_none: "Nothing added risk beyond the baseline.",
      qr_btn: "Scan QR (Camera)",
      ocr_btn: "Upload Screenshot (OCR)",
      qr_title: "Point camera at a QR code",
      qr_close: "Close",
      qr_hint: "Scanning locally in your browser — no video is uploaded.",
      qr_starting: "Starting camera…",
      qr_detected: "QR code detected — analyzing link…",
      qr_no_camera: "Camera access was denied or no camera is available.",
      qr_unsupported: "QR decoder library failed to load. Check your connection.",
      ocr_reading: "Reading screenshot…",
      ocr_progress: (p) => `Reading screenshot (OCR ${p}%)…`,
      ocr_done: "Text extracted — checking link…",
      ocr_empty: "No readable text or QR code found in that image.",
      ocr_unavailable: "OCR engine failed to load. Check your connection.",
      ai_heading: "AI Security Explanation",
      ai_sub: "Understand your scan results with an AI-powered explanation.",
      ai_badge: "AI Assistant · On-Demand",
      ai_privacy:
        "Privacy notice: Only structured scan findings (no passwords, tokens, or personal secrets) are sent to Groq AI when you explicitly click Generate.",
      ai_generate_btn: "Generate AI Explanation",
      ai_regenerate_btn: "Regenerate AI Explanation",
      ai_loading: "Analyzing scan results with AI...",
      ai_retry: "Retry",
      ai_sec_summary: "Short Summary",
      ai_sec_reason: "Why Was It Flagged?",
      ai_sec_rules: "Rule-Based Analysis",
      ai_sec_ml: "AI Model Analysis",
      ai_sec_observations: "Important Observations",
      ai_sec_recommendations: "Recommended Actions",
      ai_sec_limits: "Limitations",
      ai_meta: (model, cached) =>
        `Generated by ${model}${cached ? " (cached)" : ""}`,
      tts_listen: "Listen to Explanation",
      tts_pause: "Pause",
      tts_resume: "Resume",
      tts_stop: "Stop",
      tts_voice: "Voice",
      tts_playing: "Playing audio...",
      tts_paused: "Playback paused",
      tts_stopped: "Playback stopped",
      tts_unavailable: "Text-to-speech is unavailable in this browser.",
    },

    hinglish: {
      html_lang: "en",
      nav_scanner: "Scanner",
      nav_session: "Session",
      nav_insights: "Model insights",
      options_btn: "Options",
      option_language: "Bhasha (Language)",
      model_pill: "Random Forest + live check",
      hero_eyebrow: "URL risk check",
      hero_title: "Link pe click karne se pehle<br /><span>usse check kar lein.</span>",
      hero_copy:
        "Koi website URL paste karein ya poora message daal dein — sirf pehla link check hoga. PhishProbe 4 cheezein dekhta hai: URL ka structure, domain ki reputation, site fetch karne par behaviour, aur page kitne third-party trackers load karta hai.",
      input_sr: "Website URL ya link wala message",
      input_placeholder:
        "https://example.com/login — ya koi message paste karein jisme link ho",
      scan_btn: "URL Check Karein",
      scan_loading: "Site check ho rahi hai…",
      meta_1: "Baaki text ignore hota hai — sirf pehla link analyze hota hai.",
      meta_2: "Trackers ginne ke liye page sirf ek baar fetch hota hai.",
      meta_3: "Koi bhi password ya credential submit nahi hota.",
      meta_4: "Ye sirf ek screening signal hai, safety ki guarantee nahi.",
      verdict_eyebrow: "Nateeja (Verdict)",
      gauge_title: "Risk score",
      risk_score_label: "risk score",
      site_heading: "Live site inspection",
      trackers_found: "Trackers mile",
      th_vendor: "Vendor",
      th_category: "Category",
      th_domain: "Domain",
      th_refs: "Refs",
      tracker_empty: "Page source mein koi known tracker nahi mila.",
      breakdown_heading: "Score kaise bana",
      breakdown_sub: "Signed points: positive risk badhata hai, negative kam karta hai.",
      reasons_note: "Jo signals score upar le gaye:",
      model_heading: "URL structure model",
      inspect_features: "Saare 15 model inputs dekhein",
      th_feature: "Feature",
      th_value: "Value",
      session_eyebrow: "Is session ka data",
      session_heading: "Session analytics",
      session_sub:
        "Sirf hostnames is browser tab mein save hote hain. Poore URLs kabhi store nahi hote.",
      clear_history: "History clear karein",
      stat_analyzed: "URLs check hue",
      stat_phishing: "Likely phishing",
      stat_avg: "Average score",
      verdict_mix: "Verdict mix",
      legend_phishing: "Phishing",
      legend_suspicious: "Suspicious",
      legend_legitimate: "Legitimate",
      chart_empty: "Yahan mix dekhne ke liye koi URL analyze karein.",
      recent_scans: "Haal ke scans",
      th_time: "Samay",
      th_host: "Host",
      th_verdict: "Verdict",
      th_score: "Score",
      history_empty: "Is session mein abhi tak koi scan nahi hua.",
      insights_eyebrow: "Model card",
      insights_heading: "Model insights",
      insights_sub:
        'Neeche diye holdout numbers <span id="datasetRows">10,000</span> labelled URLs ke fixed 80/20 split par locally measure kiye gaye hain, sirf URL-structure model ke liye.',
      showcase_heading: "Original research ke showcase figures",
      showcase_sub:
        "Ye checked-in model se alag hain; ye original study ke numbers hain, is run ke nahi.",
      holdout_heading: "Random Forest holdout performance",
      metric_accuracy: "Accuracy",
      metric_precision: "Precision",
      metric_recall: "Recall",
      metric_f1: "F1 score",
      matrix_heading: "Confusion matrix",
      pred_legit: "Pred. legitimate",
      pred_phish: "Pred. phishing",
      actual_legit: "Actual legitimate",
      actual_phish: "Actual phishing",
      matrix_note: "Rows actual labels hain; columns predictions hain.",
      balance_heading: "Class balance",
      top_signals: "Top signals",
      limits_heading: "Verdict kaise decide hota hai",
      limit_1:
        "40% se kam risk: likely legitimate. 40–59%: suspicious. 60% aur usse zyada: likely phishing.",
      limit_2:
        "URL-structure model zyada se zyada 25 points deta hai. Baaki domain reputation, live behaviour aur tracker load se aata hai.",
      limit_3:
        "Sirf page ka HTML fetch hota hai — load ke baad JS se aane wale trackers count nahi hote.",
      limit_4:
        "Zyada trackers score badhate hain, par kai legitimate sites par bhi trackers hote hain, isliye unka weight limited hai.",
      limit_5:
        'Jo sites automated requests block karti hain wahan "not fetched" dikhta hai aur score bina live signals ke banta hai.',
      limit_6:
        "Ye ek screening tool hai, guarantee nahi. Clean domain par naya phishing page bhi pass ho sakta hai.",
      footer_1: "PhishProbe lookalike · URL structure + live tracker inspection",
      footer_2: "Educational demo · Ek page fetch karta hai, forms submit nahi karta",
      level_phishing: "Likely phishing",
      level_suspicious: "Suspicious",
      level_legitimate: "Likely legitimate",
      note_phishing:
        "Kai signals fraud ki taraf ishara kar rahe hain. Yahan password ya payment details bilkul na daalein.",
      note_suspicious:
        "Is link mein kuch gadbad lag rahi hai. Koi bhi sensitive info daalne se pehle domain verify karein.",
      note_legitimate:
        "Koi bada red flag nahi mila. Fir bhi ye sirf ek sanket hai — domain khud bhi confirm karein.",
      err_empty: "Koi URL ya aisa message paste karein jisme link ho.",
      err_server: "Server is URL ko process nahi kar paaya.",
      holdout_note: (n) =>
        `Fixed random_state=42 split ke ${n} held-out URLs par evaluate kiya gaya.`,
      fact_http_status: "HTTP status",
      fact_https: "HTTPS",
      fact_https_valid: "Valid certificate",
      fact_https_yes: "Haan",
      fact_https_no: "Nahi",
      fact_live_status: "Live status",
      fact_not_reached: "Nahi pahunch paaye",
      fact_redirects: "Redirects",
      fact_none: "Koi nahi",
      fact_hop: (n) => `${n} hop${n > 1 ? "s" : ""}`,
      fact_third_party: "Third-party domains",
      fact_cookies: "Tracking cookies",
      fact_scripts: "Scripts",
      fact_page_title: "Page title",
      site_err: (e) =>
        `Nahi pahunch paaye: ${e}. Verdict sirf structure aur reputation par hai.`,
      site_note_redirect: (ms, hops, host) =>
        `${hops} redirect(s) ke baad ${ms} ms mein fetch hua; final host: ${host}.`,
      site_note_ok: (ms) =>
        `${ms} ms mein fetch hua. Neeche dikh rahe trackers page source mein mile.`,
      site_note_fail:
        "Page fetch nahi ho paaya, isliye live signals available nahi hain.",
      inline_script: "inline script",
      cookies_set: (names) => `Load par set hui tracking cookies: ${names}.`,
      cookies_none: "Load par koi visitor-tracking cookie set nahi hui.",
      pts: "pts",
      fact_fetched: (s) => `Fetched · HTTP ${s}`,
      fact_not_fetched: "Site fetch nahi hui",
      fact_trackers_summary: (t, d) =>
        `${t} trackers · ${d} third-party domains`,
      fact_model_alone: (p) => `Sirf model: ${p}%`,
      result_hint:
        "Score = baseline + URL structure + domain reputation + live behaviour + tracker load. 40% = suspicious, 60% = likely phishing.",
      lexical_note: (p) =>
        `15-feature model sirf URL text par ${p}% deta hai; ye maximum 25 points jodta hai aur akela verdict decide nahi kar sakta.`,
      reason_none: "Baseline ke alawa kisi cheez ne risk nahi badhaya.",
      qr_btn: "QR Scan (Camera)",
      ocr_btn: "Screenshot Upload (OCR)",
      qr_title: "Camera ko QR code ke saamne rakhein",
      qr_close: "Band karein",
      qr_hint: "Browser mein locally scan ho raha hai — video kahin upload nahi hota.",
      qr_starting: "Camera start ho raha hai…",
      qr_detected: "QR code mil gaya — link check ho raha hai…",
      qr_no_camera: "Camera permission nahi mili ya camera available nahi hai.",
      qr_unsupported: "QR decoder load nahi ho paaya. Connection check karein.",
      ocr_reading: "Screenshot padha ja raha hai…",
      ocr_progress: (p) => `Screenshot padha ja raha hai (OCR ${p}%)…`,
      ocr_done: "Text mil gaya — link check ho raha hai…",
      ocr_empty: "Is image mein koi readable text ya QR code nahi mila.",
      ocr_unavailable: "OCR engine load nahi ho paaya. Connection check karein.",
      ai_heading: "AI Security Explanation",
      ai_sub: "AI-powered explanation ke saath apne scan results ko samjhein.",
      ai_badge: "AI Assistant · On-Demand",
      ai_privacy:
        "Privacy notice: Jab aap Generate par click karte hain, tabhi sirf structured scan findings (bina passwords ya personal secrets ke) Groq AI ko bheji jaati hain.",
      ai_generate_btn: "Generate AI Explanation",
      ai_regenerate_btn: "Regenerate AI Explanation",
      ai_loading: "AI ke saath scan results analyze ho rahe hain...",
      ai_retry: "Dobara koshish karein",
      ai_sec_summary: "Short Summary",
      ai_sec_reason: "Ye Flag Kyun Hua?",
      ai_sec_rules: "Rule-Based Analysis",
      ai_sec_ml: "AI Model Analysis",
      ai_sec_observations: "Zaroori Observations",
      ai_sec_recommendations: "Recommended Actions",
      ai_sec_limits: "Limitations",
      ai_meta: (model, cached) =>
        `${model} se generate hua${cached ? " (cached)" : ""}`,
      tts_listen: "Listen to Explanation",
      tts_pause: "Pause",
      tts_resume: "Resume",
      tts_stop: "Stop",
      tts_voice: "Voice",
      tts_playing: "Audio chal raha hai...",
      tts_paused: "Playback ruk gaya hai",
      tts_stopped: "Playback band",
      tts_unavailable: "Is browser mein text-to-speech uplabdh nahi hai.",
    },

    hi: {
      html_lang: "hi",
      nav_scanner: "स्कैनर",
      nav_session: "सेशन",
      nav_insights: "मॉडल इनसाइट्स",
      options_btn: "विकल्प",
      option_language: "भाषा (Language)",
      model_pill: "Random Forest + लाइव जांच",
      hero_eyebrow: "URL जोखिम जांच",
      hero_title: "भरोसा करने से पहले<br /><span>लिंक को जांच लें।</span>",
      hero_copy:
        "कोई वेब पता पेस्ट करें या पूरा संदेश डालें — केवल पहला लिंक जांचा जाएगा। PhishProbe चार चीज़ें देखता है: URL की संरचना, डोमेन की प्रतिष्ठा, साइट लोड होने पर व्यवहार, और पेज कितने थर्ड-पार्टी ट्रैकर्स लोड करता है।",
      input_sr: "वेबसाइट URL या लिंक वाला संदेश",
      input_placeholder:
        "https://example.com/login — या लिंक वाला संदेश पेस्ट करें",
      scan_btn: "URL जांचें",
      scan_loading: "साइट जांची जा रही है…",
      meta_1: "बाकी टेक्स्ट अनदेखा किया जाता है — केवल पहला लिंक जांचा जाता है।",
      meta_2: "ट्रैकर्स गिनने के लिए पेज केवल एक बार लोड होता है।",
      meta_3: "कोई भी पासवर्ड या क्रेडेंशियल सबमिट नहीं होता।",
      meta_4: "यह केवल प्रारंभिक जांच संकेत है, सुरक्षा की गारंटी नहीं।",
      verdict_eyebrow: "निर्णय (Verdict)",
      gauge_title: "जोखिम स्कोर",
      risk_score_label: "जोखिम स्कोर",
      site_heading: "लाइव साइट जांच",
      trackers_found: "मिले ट्रैकर्स",
      th_vendor: "वेंडर",
      th_category: "श्रेणी",
      th_domain: "डोमेन",
      th_refs: "रेफ़्स",
      tracker_empty: "पेज सोर्स में कोई ज्ञात ट्रैकर नहीं मिला।",
      breakdown_heading: "स्कोर कैसे बना",
      breakdown_sub: "अंक: धनात्मक (+) जोखिम बढ़ाता है, ऋणात्मक (−) कम करता है।",
      reasons_note: "जिन संकेतों ने स्कोर बढ़ाया:",
      model_heading: "URL संरचना मॉडल",
      inspect_features: "सभी 15 मॉडल इनपुट देखें",
      th_feature: "फ़ीचर",
      th_value: "मान",
      session_eyebrow: "यह सेशन",
      session_heading: "सेशन विश्लेषण",
      session_sub:
        "केवल होस्टनाम इस ब्राउज़र टैब में रहते हैं। पूरे URL कभी सेव नहीं होते।",
      clear_history: "इतिहास साफ़ करें",
      stat_analyzed: "जांचे गए URL",
      stat_phishing: "संभावित फ़िशिंग",
      stat_avg: "औसत स्कोर",
      verdict_mix: "निर्णय अनुपात",
      legend_phishing: "फ़िशिंग",
      legend_suspicious: "संदिग्ध",
      legend_legitimate: "वैध",
      chart_empty: "अनुपात देखने के लिए कोई जांच चलाएं।",
      recent_scans: "हाल की जांचें",
      th_time: "समय",
      th_host: "होस्ट",
      th_verdict: "निर्णय",
      th_score: "स्कोर",
      history_empty: "इस सेशन में अभी कोई जांच नहीं हुई है।",
      insights_eyebrow: "मॉडल कार्ड",
      insights_heading: "मॉडल इनसाइट्स",
      insights_sub:
        'नीचे दिए होल्डआउट आँकड़े <span id="datasetRows">10,000</span> लेबल्ड URLs के 80/20 विभाजन पर स्थानीय रूप से मापे गए हैं, केवल URL-संरचना मॉडल के लिए।',
      showcase_heading: "मूल शोध के शोकेस आँकड़े",
      showcase_sub:
        "ये चेक-इन मॉडल से अलग हैं; ये मूल अध्ययन का विवरण देते हैं, इस रन का नहीं।",
      holdout_heading: "Random Forest होल्डआउट प्रदर्शन",
      metric_accuracy: "सटीकता (Accuracy)",
      metric_precision: "प्रिसिशन",
      metric_recall: "रिकॉल",
      metric_f1: "F1 स्कोर",
      matrix_heading: "कन्फ़्यूज़न मैट्रिक्स",
      pred_legit: "अनुमानित वैध",
      pred_phish: "अनुमानित फ़िशिंग",
      actual_legit: "वास्तविक वैध",
      actual_phish: "वास्तविक फ़िशिंग",
      matrix_note: "पंक्तियाँ वास्तविक लेबल हैं; कॉलम अनुमान हैं।",
      balance_heading: "क्लास संतुलन",
      top_signals: "प्रमुख संकेत",
      limits_heading: "निर्णय कैसे तय होता है",
      limit_1:
        "40% से कम जोखिम: संभवतः वैध। 40–59%: संदिग्ध। 60% और अधिक: संभावित फ़िशिंग।",
      limit_2:
        "URL-संरचना मॉडल अधिकतम 25 अंक देता है। डोमेन प्रतिष्ठा, लाइव व्यवहार और ट्रैकर लोड बाकी तय करते हैं।",
      limit_3:
        "केवल पेज का HTML लोड होता है — लोड के बाद JS द्वारा जोड़े गए ट्रैकर्स नहीं गिने जाते।",
      limit_4:
        "अधिक ट्रैकर्स स्कोर बढ़ाते हैं, लेकिन कई वैध साइट्स में भी ट्रैकर्स होते हैं, इसलिए इसका भार सीमित है।",
      limit_5:
        'जो साइट्स ऑटोमेटेड अनुरोध ब्लॉक करती हैं वहाँ "पहुंच नहीं हुई" दिखता है और स्कोर बिना लाइव संकेतों के बनता है।',
      limit_6:
        "यह एक जांच उपकरण है, गारंटी नहीं। साफ़ डोमेन पर नया फ़िशिंग पेज भी पास हो सकता है।",
      footer_1: "PhishProbe lookalike · URL संरचना + लाइव ट्रैकर जांच",
      footer_2: "शैक्षिक डेमो · एक पेज लोड करता है, फ़ॉर्म सबमिट नहीं करता",
      level_phishing: "संभावित फ़िशिंग",
      level_suspicious: "संदिग्ध",
      level_legitimate: "संभवतः वैध",
      note_phishing:
        "कई संकेत धोखाधड़ी की ओर इशारा करते हैं। यहाँ पासवर्ड या भुगतान विवरण न डालें।",
      note_suspicious:
        "इस लिंक में कुछ संदिग्ध लग रहा है। कोई भी संवेदनशील जानकारी डालने से पहले डोमेन की पुष्टि करें।",
      note_legitimate:
        "कोई बड़ा खतरा नहीं मिला। फिर भी यह केवल संकेत है — डोमेन की पुष्टि स्वयं भी करें।",
      err_empty: "कोई URL या लिंक वाला संदेश पेस्ट करें।",
      err_server: "सर्वर इस URL को प्रोसेस नहीं कर सका।",
      holdout_note: (n) =>
        `फिक्स्ड random_state=42 विभाजन के ${n} होल्ड-आउट URLs पर मूल्यांकित।`,
      fact_http_status: "HTTP स्थिति",
      fact_https: "HTTPS",
      fact_https_valid: "वैध प्रमाणपत्र",
      fact_https_yes: "हाँ",
      fact_https_no: "नहीं",
      fact_live_status: "लाइव स्थिति",
      fact_not_reached: "पहुंच नहीं हुई",
      fact_redirects: "रीडायरेक्ट्स",
      fact_none: "कोई नहीं",
      fact_hop: (n) => `${n} हॉप`,
      fact_third_party: "थर्ड-पार्टी डोमेन",
      fact_cookies: "ट्रैकिंग कुकीज़",
      fact_scripts: "स्क्रिप्ट्स",
      fact_page_title: "पेज शीर्षक",
      site_err: (e) =>
        `पहुंच नहीं हुई: ${e}। निर्णय केवल संरचना और प्रतिष्ठा पर आधारित है।`,
      site_note_redirect: (ms, hops, host) =>
        `${hops} रीडायरेक्ट के बाद ${ms} ms में लोड हुआ; अंतिम होस्ट: ${host}।`,
      site_note_ok: (ms) =>
        `${ms} ms में लोड हुआ। नीचे दिखाए ट्रैकर्स पेज सोर्स में मिले।`,
      site_note_fail:
        "पेज लोड नहीं हो सका, इसलिए लाइव संकेत उपलब्ध नहीं हैं।",
      inline_script: "इनलाइन स्क्रिप्ट",
      cookies_set: (names) => `लोड पर सेट ट्रैकिंग कुकीज़: ${names}।`,
      cookies_none: "लोड पर कोई विज़िटर-ट्रैकिंग कुकी सेट नहीं हुई।",
      pts: "अंक",
      fact_fetched: (s) => `लोड हुआ · HTTP ${s}`,
      fact_not_fetched: "साइट लोड नहीं हुई",
      fact_trackers_summary: (t, d) =>
        `${t} ट्रैकर्स · ${d} थर्ड-पार्टी डोमेन`,
      fact_model_alone: (p) => `केवल मॉडल: ${p}%`,
      result_hint:
        "स्कोर = बेसलाइन + URL संरचना + डोमेन प्रतिष्ठा + लाइव व्यवहार + ट्रैकर लोड। 40% = संदिग्ध, 60% = संभावित फ़िशिंग।",
      lexical_note: (p) =>
        `15-फ़ीचर मॉडल केवल URL टेक्स्ट पर ${p}% देता है; यह अधिकतम 25 अंक जोड़ता है और अकेले निर्णय तय नहीं कर सकता।`,
      reason_none: "बेसलाइन के अलावा किसी संकेत ने जोखिम नहीं बढ़ाया।",
      qr_btn: "QR स्कैन (कैमरा)",
      ocr_btn: "स्क्रीनशॉट अपलोड (OCR)",
      qr_title: "कैमरा को QR कोड के सामने रखें",
      qr_close: "बंद करें",
      qr_hint: "ब्राउज़र में लोकल स्कैन हो रहा है — कोई वीडियो अपलोड नहीं होता।",
      qr_starting: "कैमरा शुरू हो रहा है…",
      qr_detected: "QR कोड मिल गया — लिंक जांचा जा रहा है…",
      qr_no_camera: "कैमरा की अनुमति नहीं मिली या कैमरा उपलब्ध नहीं है।",
      qr_unsupported: "QR डिकोडर लोड नहीं हो सका। इंटरनेट कनेक्शन जांचें।",
      ocr_reading: "स्क्रीनशॉट पढ़ा जा रहा है…",
      ocr_progress: (p) => `स्क्रीनशॉट पढ़ा जा रहा है (OCR ${p}%)…`,
      ocr_done: "टेक्स्ट मिल गया — लिंक जांचा जा रहा है…",
      ocr_empty: "इस इमेज में कोई पढ़ने योग्य टेक्स्ट या QR कोड नहीं मिला।",
      ocr_unavailable: "OCR इंजन लोड नहीं हो सका। इंटरनेट कनेक्शन जांचें।",
      ai_heading: "AI सुरक्षा व्याख्या",
      ai_sub: "AI आधारित व्याख्या के साथ अपने स्कैन परिणामों को सरल भाषा में समझें।",
      ai_badge: "AI सहायक · ऑन-डिमांड",
      ai_privacy:
        "गोपनीयता सूचना: जब आप Generate पर क्लिक करते हैं, केवल तभी संरचनात्मक स्कैन निष्कर्ष (बिना पासवर्ड या निजी जानकारी के) Groq AI को भेजे जाते हैं।",
      ai_generate_btn: "Generate AI Explanation",
      ai_regenerate_btn: "Regenerate AI Explanation",
      ai_loading: "AI के साथ स्कैन परिणामों का विश्लेषण हो रहा है...",
      ai_retry: "पुनः प्रयास करें",
      ai_sec_summary: "संक्षिप्त सारांश",
      ai_sec_reason: "इसे क्यों चिह्नित किया गया?",
      ai_sec_rules: "नियम-आधारित विश्लेषण",
      ai_sec_ml: "AI मॉडल विश्लेषण",
      ai_sec_observations: "महत्वपूर्ण अवलोकन",
      ai_sec_recommendations: "सुझाए गए कदम",
      ai_sec_limits: "सीमाएं",
      ai_meta: (model, cached) =>
        `${model} द्वारा निर्मित${cached ? " (कैश्ड)" : ""}`,
      tts_listen: "व्याख्या सुनें",
      tts_pause: "रोकें",
      tts_resume: "जारी रखें",
      tts_stop: "बंद करें",
      tts_voice: "आवाज़",
      tts_playing: "ऑडियो चल रहा है...",
      tts_paused: "ऑडियो रुका हुआ है",
      tts_stopped: "ऑडियो बंद",
      tts_unavailable: "इस ब्राउज़र में टेक्स्ट-टू-स्पीच उपलब्ध नहीं है।",
    },
  };

  let currentLang = "en";
  let analytics = null;
  let history = [];
  let lastResult = null;

  function t(key, ...args) {
    const dict = I18N[currentLang] || I18N.en;
    const val = dict[key] !== undefined ? dict[key] : I18N.en[key];
    return typeof val === "function" ? val(...args) : val;
  }

  function levelLabel(level) {
    return t(`level_${level}`) || level;
  }

  function loadLanguage() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved && I18N[saved]) currentLang = saved;
    } catch {
      /* ignore storage errors */
    }
    if (langSelect) langSelect.value = currentLang;
  }

  function applyLanguage(lang) {
    currentLang = I18N[lang] ? lang : "en";
    try {
      localStorage.setItem(LANG_KEY, currentLang);
    } catch {
      /* ignore storage errors */
    }
    if (langSelect) langSelect.value = currentLang;
    document.documentElement.lang = t("html_lang");

    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      const text = t(key);
      if (text !== undefined) node.textContent = text;
    });

    document.querySelectorAll("[data-i18n-html]").forEach((node) => {
      const key = node.getAttribute("data-i18n-html");
      const html = t(key);
      if (html !== undefined) node.innerHTML = html;
    });

    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      const key = node.getAttribute("data-i18n-placeholder");
      const text = t(key);
      if (text !== undefined) node.setAttribute("placeholder", text);
    });

    if (scanBtn.disabled) {
      scanLabel.textContent = t("scan_loading");
    }
    if (generateExplainLabel) {
      generateExplainLabel.textContent = hasExplanationForCurrentScan
        ? t("ai_regenerate_btn")
        : t("ai_generate_btn");
    }

    if (analytics) renderAnalytics(analytics);
    renderHistory();
    if (lastResult) renderResult(lastResult);
  }

  function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    errorBox.hidden = true;
    errorBox.textContent = "";
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function percent(value) {
    return `${(value * 100).toFixed(1)}%`;
  }

  async function loadJSON(url, options) {
    const response = await fetch(`${API}${url}`, options);
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = payload.detail;
      throw new Error(
        typeof detail === "string" ? detail : t("err_server")
      );
    }
    return payload;
  }

  /* ---------- Analytics / model insights ---------- */

  function renderImportance(container, items, limit, compact) {
    container.textContent = "";
    const max = Math.max(...items.map((item) => item.importance), 0.0001);
    items.slice(0, limit).forEach((item) => {
      const row = el("div", "bar-row");
      row.append(el("span", "bar-label", item.label));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-value");
      fill.style.width = `${Math.max(2, (item.importance / max) * 100)}%`;
      track.append(fill);
      row.append(track);
      if (!compact) row.append(el("span", "num", item.importance.toFixed(3)));
      container.append(row);
    });
  }

  function renderAnalytics(data) {
    analytics = data;
    const { holdout } = data;

    $("metricAccuracy").textContent = percent(holdout.accuracy);
    $("metricPrecision").textContent = percent(holdout.precision);
    $("metricRecall").textContent = percent(holdout.recall);
    $("metricF1").textContent = percent(holdout.f1);
    $("holdoutNote").textContent = t(
      "holdout_note",
      holdout.test_size.toLocaleString()
    );

    const [tn, fp, fn, tp] = holdout.confusion_matrix.flat();
    $("tn").textContent = tn.toLocaleString();
    $("fp").textContent = fp.toLocaleString();
    $("fn").textContent = fn.toLocaleString();
    $("tp").textContent = tp.toLocaleString();

    const total = data.class_counts[0] + data.class_counts[1] || 1;
    $("balanceLegitimate").style.width = `${(data.class_counts[0] / total) * 100}%`;
    $("balancePhishing").style.width = `${(data.class_counts[1] / total) * 100}%`;
    $("balanceLegitCount").textContent = data.class_counts[0].toLocaleString();
    $("balancePhishCount").textContent = data.class_counts[1].toLocaleString();
    const datasetRows = $("datasetRows");
    if (datasetRows) datasetRows.textContent = data.dataset_rows.toLocaleString();

    const showcase = $("showcaseStats");
    showcase.textContent = "";
    data.showcase.forEach((item) => {
      const cell = el("div");
      cell.append(el("span", null, item.label));
      cell.append(el("strong", null, item.value));
      showcase.append(cell);
    });

    renderImportance($("insightBars"), data.feature_importance, 6, true);
    if (lastResult) renderFeatures(lastResult.features);
  }

  /* ---------- Result: site inspection ---------- */

  function factCell(label, value, tone) {
    const cell = el("div", "fact-cell");
    cell.append(el("span", null, label));
    cell.append(el("strong", tone ? `fact-value ${tone}` : "fact-value", value));
    return cell;
  }

  function renderSite(site) {
    const facts = $("siteFacts");
    facts.textContent = "";

    if (site.fetched) {
      facts.append(factCell(t("fact_http_status"), String(site.status), "ok"));
      facts.append(
        factCell(
          t("fact_https"),
          site.https
            ? site.tls_valid
              ? t("fact_https_valid")
              : t("fact_https_yes")
            : t("fact_https_no"),
          site.https ? "ok" : "bad"
        )
      );
    } else {
      facts.append(factCell(t("fact_live_status"), t("fact_not_reached"), "bad"));
    }

    const redirects = site.redirects || [];
    facts.append(
      factCell(
        t("fact_redirects"),
        redirects.length ? t("fact_hop", redirects.length) : t("fact_none"),
        site.cross_domain_redirect ? "bad" : ""
      )
    );
    facts.append(
      factCell(t("fact_third_party"), String(site.third_party_domains || 0))
    );
    facts.append(
      factCell(
        t("fact_cookies"),
        String((site.cookies || {}).tracking || 0),
        (site.cookies || {}).tracking > 0 ? "warn" : ""
      )
    );
    facts.append(factCell(t("fact_scripts"), String(site.script_count || 0)));

    if (site.title) {
      const titleCell = el("div", "fact-cell wide");
      titleCell.append(el("span", null, t("fact_page_title")));
      titleCell.append(el("strong", "fact-value", site.title));
      facts.append(titleCell);
    }

    const siteError = $("siteError");
    if (site.error) {
      siteError.textContent = t("site_err", site.error);
      siteError.hidden = false;
    } else {
      siteError.hidden = true;
    }

    const note = $("siteNote");
    if (site.fetched) {
      const finalHost = site.final_host || "";
      const changed = finalHost && finalHost !== lastResult?.host;
      note.textContent = changed
        ? t("site_note_redirect", site.elapsed_ms, redirects.length, finalHost)
        : t("site_note_ok", site.elapsed_ms);
    } else {
      note.textContent = t("site_note_fail");
    }

    const body = $("trackerRows");
    body.textContent = "";
    const trackers = site.trackers || [];
    trackers.forEach((tracker) => {
      const row = document.createElement("tr");
      row.append(el("td", null, tracker.vendor));
      const categoryCell = el("td");
      categoryCell.append(
        el("span", "tag", String(tracker.category).toLowerCase())
      );
      row.append(categoryCell);
      row.append(el("td", "mono", tracker.domain || t("inline_script")));
      row.append(el("td", "num", String(tracker.hits)));
      body.append(row);
    });
    $("trackerCount").textContent = String(site.tracker_count || 0);
    $("trackerEmpty").hidden = trackers.length > 0;

    const cookies = site.cookies || {};
    const names = cookies.tracking_names || [];
    $("cookieInfo").textContent = names.length
      ? t("cookies_set", names.join(", "))
      : t("cookies_none");
  }

  function renderBreakdown(items) {
    const list = $("breakdownList");
    list.textContent = "";
    items.forEach((item) => {
      const li = el("li", "breakdown-row");
      const head = el("div", "breakdown-head");
      head.append(el("span", "breakdown-label", item.label));
      const delta = item.delta;
      const signed = `${delta > 0 ? "+" : ""}${Math.round(delta * 100)} ${t("pts")}`;
      head.append(
        el(
          "span",
          `delta ${delta > 0 ? "pos" : delta < 0 ? "neg" : "zero"}`,
          signed
        )
      );
      li.append(head);
      li.append(el("p", "breakdown-detail", item.detail));
      list.append(li);
    });
  }

  /* ---------- Result ---------- */

  function renderFeatures(features) {
    const labels = new Map(
      (analytics?.features || []).map((item) => [item.key, item.label])
    );
    const body = $("featureRows");
    body.textContent = "";
    Object.entries(features).forEach(([key, value]) => {
      const row = document.createElement("tr");
      row.append(el("td", null, labels.get(key) || key));
      row.append(el("td", "num", String(value)));
      body.append(row);
    });
  }

  function renderResult(result) {
    const isNew = lastResult !== result;
    lastResult = result;
    const site = result.site || {};
    const level = LEVELS.includes(result.level) ? result.level : "legitimate";

    const badge = $("verdictBadge");
    badge.textContent = levelLabel(level);
    badge.className = `badge ${level}`;

    $("resultHost").textContent = result.host;
    $("verdictNote").textContent = t(`note_${level}`);

    const score = result.score;
    $("scoreValue").textContent = `${Math.round(score * 100)}%`;

    const gauge = $("gaugeFill");
    const offset = ARC_LENGTH * (1 - Math.min(Math.max(score, 0), 1));
    gauge.style.stroke = LEVEL_COLOR[level];
    gauge.style.strokeDashoffset = String(offset);

    $("factLive").textContent = site.fetched
      ? t("fact_fetched", site.status)
      : t("fact_not_fetched");
    $("factTrackers").textContent = t(
      "fact_trackers_summary",
      site.tracker_count || 0,
      site.third_party_domains || 0
    );
    $("factModel").textContent = t(
      "fact_model_alone",
      Math.round((result.lexical_score || 0) * 100)
    );

    $("resultHint").textContent = t("result_hint");

    $("lexicalNote").textContent = t(
      "lexical_note",
      Math.round((result.lexical_score || 0) * 100)
    );

    renderSite(site);
    renderBreakdown(result.breakdown || []);
    renderReasons(result.reasons || []);
    renderFeatures(result.features);

    const items = analytics?.feature_importance || [];
    if (items.length) renderImportance($("importanceBars"), items, 8, false);

    resultSection.hidden = false;
    if (isNew) {
      resetExplanationUI();
      resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function renderReasons(reasons) {
    const list = $("reasonList");
    list.textContent = "";
    if (!reasons.length) {
      list.append(el("li", null, t("reason_none")));
      return;
    }
    reasons.forEach((reason) => list.append(el("li", null, reason)));
  }

  async function analyze(event) {
    event.preventDefault();
    // The whole pasted message is sent as-is; the server keeps only the first
    // link in it and ignores the surrounding text.
    const url = input.value.trim();
    clearError();
    if (!url) {
      showError(t("err_empty"));
      input.focus();
      return;
    }

    scanBtn.disabled = true;
    scanLabel.textContent = t("scan_loading");
    try {
      const result = await loadJSON("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      renderResult(result);
      addHistory(result);
    } catch (error) {
      showError(error.message);
    } finally {
      scanBtn.disabled = false;
      scanLabel.textContent = t("scan_btn");
    }
  }

  /* ---------- Session history ---------- */

  function loadHistory() {
    try {
      const stored = JSON.parse(sessionStorage.getItem(HISTORY_KEY) || "[]");
      history = Array.isArray(stored) ? stored.slice(0, HISTORY_LIMIT) : [];
    } catch {
      history = [];
    }
    renderHistory();
  }

  function saveHistory() {
    try {
      sessionStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch {
      /* Storage may be unavailable; the table still works for this page. */
    }
  }

  function addHistory(result) {
    history.unshift({
      time: new Date().toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      }),
      host: result.host,
      level: result.level,
      verdict: result.verdict,
      score: Math.round(result.score * 1000) / 10,
    });
    history = history.slice(0, HISTORY_LIMIT);
    saveHistory();
    renderHistory();
  }

  function renderHistory() {
    const total = history.length;
    const count = (level) => history.filter((item) => item.level === level).length;
    const phishing = count("phishing");
    const suspicious = count("suspicious");
    const legitimate = count("legitimate");
    const average = total
      ? history.reduce((sum, item) => sum + item.score, 0) / total
      : 0;

    $("statTotal").textContent = String(total);
    $("statFlagged").textContent = String(phishing);
    $("statAverage").textContent = `${average.toFixed(1)}%`;

    const donut = $("verdictDonut");
    const phishEnd = total ? (phishing / total) * 100 : 0;
    const suspEnd = total ? phishEnd + (suspicious / total) * 100 : 0;
    donut.style.background = `conic-gradient(var(--phish) 0 ${phishEnd}%, var(--warn) ${phishEnd}% ${suspEnd}%, var(--safe) ${suspEnd}% 100%)`;
    $("donutTotal").textContent = String(total);
    $("legendPhishing").textContent = String(phishing);
    $("legendSuspicious").textContent = String(suspicious);
    $("legendLegitimate").textContent = String(legitimate);
    $("chartEmpty").hidden = total > 0;

    const body = $("historyRows");
    body.textContent = "";
    history.forEach((item) => {
      const level = LEVELS.includes(item.level) ? item.level : "legitimate";
      const row = document.createElement("tr");
      row.append(el("td", null, item.time));
      row.append(el("td", "mono", item.host));
      const verdictCell = el("td");
      verdictCell.append(el("span", `badge ${level}`, levelLabel(level)));
      row.append(verdictCell);
      row.append(el("td", "num", `${item.score.toFixed(1)}%`));
      body.append(row);
    });
    $("historyEmpty").hidden = total > 0;
  }

  function clearHistory() {
    history = [];
    saveHistory();
    renderHistory();
    lastResult = null;
    resetExplanationUI();
    resultSection.hidden = true;
  }

  /* ---------- On-demand AI Security Explanation & TTS ---------- */

  const generateExplainBtn = $("generateExplainBtn");
  const generateExplainLabel = $("generateExplainLabel");
  const explainLoading = $("explainLoading");
  const explainMeta = $("explainMeta");
  const explainError = $("explainError");
  const explainErrorText = $("explainErrorText");
  const retryExplainBtn = $("retryExplainBtn");
  const explainContent = $("explainContent");

  const ttsListenBtn = $("ttsListenBtn");
  const ttsPauseBtn = $("ttsPauseBtn");
  const ttsResumeBtn = $("ttsResumeBtn");
  const ttsStopBtn = $("ttsStopBtn");
  const ttsVoiceWrap = $("ttsVoiceWrap");
  const ttsVoiceSelect = $("ttsVoiceSelect");
  const ttsState = $("ttsState");

  let explainInFlight = false;
  let lastExplanation = null;
  let hasExplanationForCurrentScan = false;
  let activeAudio = null;
  let activeAudioUrl = null;
  let availableVoices = [];

  function setTtsButtons(state) {
    if (!ttsListenBtn) return;
    if (state === "playing") {
      ttsListenBtn.hidden = true;
      ttsPauseBtn.hidden = false;
      ttsResumeBtn.hidden = true;
      ttsStopBtn.hidden = false;
      ttsState.textContent = t("tts_playing");
    } else if (state === "paused") {
      ttsListenBtn.hidden = true;
      ttsPauseBtn.hidden = true;
      ttsResumeBtn.hidden = false;
      ttsStopBtn.hidden = false;
      ttsState.textContent = t("tts_paused");
    } else {
      ttsListenBtn.hidden = false;
      ttsPauseBtn.hidden = true;
      ttsResumeBtn.hidden = true;
      ttsStopBtn.hidden = true;
      ttsState.textContent = state === "stopped" ? t("tts_stopped") : "";
    }
  }

  function stopTts(silent = false) {
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    if (activeAudio) {
      activeAudio.pause();
      activeAudio.src = "";
      activeAudio = null;
    }
    if (activeAudioUrl) {
      URL.revokeObjectURL(activeAudioUrl);
      activeAudioUrl = null;
    }
    setTtsButtons(silent ? "idle" : "stopped");
  }

  function resetExplanationUI() {
    stopTts(true);
    lastExplanation = null;
    hasExplanationForCurrentScan = false;
    explainInFlight = false;
    if (generateExplainBtn) generateExplainBtn.disabled = false;
    if (generateExplainLabel) generateExplainLabel.textContent = t("ai_generate_btn");
    if (explainLoading) explainLoading.hidden = true;
    if (explainMeta) {
      explainMeta.hidden = true;
      explainMeta.textContent = "";
    }
    if (explainError) explainError.hidden = true;
    if (explainContent) explainContent.hidden = true;
  }

  function renderExplanation(payload) {
    const exp = payload?.explanation || {};
    lastExplanation = exp;
    hasExplanationForCurrentScan = true;

    $("explainSummary").textContent = exp.summary || "";
    $("explainRiskReason").textContent = exp.risk_reason || "";
    $("explainRuleAnalysis").textContent = exp.rule_analysis || "";
    $("explainMlAnalysis").textContent = exp.ml_analysis || "";
    $("explainLimitations").textContent = exp.limitations || "";

    const obsList = $("explainObservations");
    obsList.textContent = "";
    (exp.important_observations || []).forEach((item) => {
      obsList.append(el("li", null, item));
    });

    const recList = $("explainRecommendations");
    recList.textContent = "";
    (exp.user_recommendations || []).forEach((item) => {
      recList.append(el("li", null, item));
    });

    if (explainMeta && payload?.model) {
      explainMeta.textContent = t("ai_meta", payload.model, Boolean(payload.cached));
      explainMeta.hidden = false;
    }
    if (generateExplainLabel) {
      generateExplainLabel.textContent = t("ai_regenerate_btn");
    }
    explainContent.hidden = false;
    stopTts(true);
  }

  async function requestExplanation(regenerate = false) {
    if (!lastResult?.scan_id || explainInFlight) return;
    explainInFlight = true;
    stopTts(true);

    generateExplainBtn.disabled = true;
    explainLoading.hidden = false;
    explainError.hidden = true;

    try {
      const payload = await loadJSON("/api/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scan_id: lastResult.scan_id,
          scan_type: lastResult.scan_type || "url",
          language: currentLang,
          regenerate: Boolean(regenerate),
        }),
      });
      renderExplanation(payload);
    } catch (error) {
      explainErrorText.textContent = error?.message || t("err_server");
      explainError.hidden = false;
    } finally {
      explainInFlight = false;
      generateExplainBtn.disabled = false;
      explainLoading.hidden = true;
    }
  }

  function buildSpokenText(exp) {
    if (!exp) return "";
    const parts = [
      exp.summary,
      exp.risk_reason,
      exp.rule_analysis,
      exp.ml_analysis,
      ...(Array.isArray(exp.important_observations) ? exp.important_observations.slice(0, 3) : []),
      ...(Array.isArray(exp.user_recommendations) ? exp.user_recommendations.slice(0, 3) : []),
      exp.limitations,
    ].filter((part) => typeof part === "string" && part.trim().length > 0);
    return parts.join(" ");
  }

  function populateVoices() {
    if (!("speechSynthesis" in window) || !ttsVoiceSelect || !ttsVoiceWrap) return;
    const voices = window.speechSynthesis.getVoices() || [];
    availableVoices = voices;
    ttsVoiceSelect.textContent = "";
    if (!voices.length) {
      ttsVoiceWrap.hidden = true;
      return;
    }
    voices.forEach((voice, idx) => {
      const opt = document.createElement("option");
      opt.value = String(idx);
      opt.textContent = `${voice.name} (${voice.lang})`;
      ttsVoiceSelect.append(opt);
    });
    ttsVoiceWrap.hidden = false;
  }

  async function startTts() {
    if (!lastExplanation) return;
    const spoken = buildSpokenText(lastExplanation);
    if (!spoken) return;

    stopTts(true);

    if ("speechSynthesis" in window && typeof window.SpeechSynthesisUtterance === "function") {
      try {
        const utterance = new window.SpeechSynthesisUtterance(spoken);
        const selectedIdx = Number(ttsVoiceSelect?.value);
        if (Number.isInteger(selectedIdx) && availableVoices[selectedIdx]) {
          utterance.voice = availableVoices[selectedIdx];
        }
        utterance.onstart = () => setTtsButtons("playing");
        utterance.onpause = () => setTtsButtons("paused");
        utterance.onresume = () => setTtsButtons("playing");
        utterance.onend = () => setTtsButtons("idle");
        utterance.onerror = () => {
          setTtsButtons("idle");
          ttsState.textContent = t("tts_unavailable");
        };
        setTtsButtons("playing");
        window.speechSynthesis.speak(utterance);
        return;
      } catch {
        /* Fall through to backend TTS fallback */
      }
    }

    try {
      const response = await fetch(`${API}/api/tts`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: spoken.slice(0, 2000) }),
      });
      if (!response.ok) throw new Error("tts_unavailable");
      const blob = await response.blob();
      activeAudioUrl = URL.createObjectURL(blob);
      activeAudio = new Audio(activeAudioUrl);
      activeAudio.onended = () => stopTts(true);
      activeAudio.onerror = () => {
        stopTts(true);
        ttsState.textContent = t("tts_unavailable");
      };
      await activeAudio.play();
      setTtsButtons("playing");
    } catch {
      stopTts(true);
      ttsState.textContent = t("tts_unavailable");
    }
  }

  function pauseTts() {
    if ("speechSynthesis" in window && window.speechSynthesis.speaking) {
      window.speechSynthesis.pause();
      setTtsButtons("paused");
    } else if (activeAudio && !activeAudio.paused) {
      activeAudio.pause();
      setTtsButtons("paused");
    }
  }

  function resumeTts() {
    if ("speechSynthesis" in window && window.speechSynthesis.paused) {
      window.speechSynthesis.resume();
      setTtsButtons("playing");
    } else if (activeAudio && activeAudio.paused) {
      activeAudio.play().catch(() => stopTts(true));
      setTtsButtons("playing");
    }
  }

  if (generateExplainBtn) {
    generateExplainBtn.addEventListener("click", () => {
      requestExplanation(hasExplanationForCurrentScan);
    });
  }
  if (retryExplainBtn) {
    retryExplainBtn.addEventListener("click", () => {
      requestExplanation(hasExplanationForCurrentScan);
    });
  }
  if (ttsListenBtn) ttsListenBtn.addEventListener("click", startTts);
  if (ttsPauseBtn) ttsPauseBtn.addEventListener("click", pauseTts);
  if (ttsResumeBtn) ttsResumeBtn.addEventListener("click", resumeTts);
  if (ttsStopBtn) ttsStopBtn.addEventListener("click", () => stopTts(false));

  if ("speechSynthesis" in window) {
    populateVoices();
    if (typeof window.speechSynthesis.addEventListener === "function") {
      window.speechSynthesis.addEventListener("voiceschanged", populateVoices);
    } else {
      window.speechSynthesis.onvoiceschanged = populateVoices;
    }
  }

  /* ---------- QR camera scanner & screenshot OCR ---------- */

  let qrStream = null;
  let qrRafId = 0;
  let barcodeDetector = null;

  function setToolStatus(message) {
    if (!toolStatus) return;
    if (!message) {
      toolStatus.hidden = true;
      toolStatus.textContent = "";
    } else {
      toolStatus.textContent = message;
      toolStatus.hidden = false;
    }
  }

  function submitExtractedText(text, statusMsg) {
    input.value = text;
    if (statusMsg) setToolStatus(statusMsg);
    form.requestSubmit();
  }

  function stopQrScanner() {
    if (qrRafId) {
      cancelAnimationFrame(qrRafId);
      qrRafId = 0;
    }
    if (qrStream) {
      qrStream.getTracks().forEach((track) => track.stop());
      qrStream = null;
    }
    if (qrVideo) qrVideo.srcObject = null;
    if (qrPanel) qrPanel.hidden = true;
  }

  async function scanQrFrame() {
    if (!qrStream || !qrVideo || qrPanel.hidden) return;
    if (qrVideo.readyState >= 2 && qrVideo.videoWidth > 0) {
      try {
        if ("BarcodeDetector" in window) {
          if (!barcodeDetector) {
            barcodeDetector = new window.BarcodeDetector({ formats: ["qr_code"] });
          }
          const codes = await barcodeDetector.detect(qrVideo);
          if (codes.length && codes[0].rawValue) {
            const value = codes[0].rawValue.trim();
            stopQrScanner();
            submitExtractedText(value, t("qr_detected"));
            return;
          }
        } else if (typeof window.jsQR === "function") {
          const ctx = qrCanvas.getContext("2d", { willReadFrequently: true });
          qrCanvas.width = qrVideo.videoWidth;
          qrCanvas.height = qrVideo.videoHeight;
          ctx.drawImage(qrVideo, 0, 0, qrCanvas.width, qrCanvas.height);
          const imageData = ctx.getImageData(0, 0, qrCanvas.width, qrCanvas.height);
          const code = window.jsQR(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: "dontInvert",
          });
          if (code && code.data) {
            const value = code.data.trim();
            stopQrScanner();
            submitExtractedText(value, t("qr_detected"));
            return;
          }
        }
      } catch {
        /* Ignore transient frame decode errors and keep scanning. */
      }
    }
    qrRafId = requestAnimationFrame(scanQrFrame);
  }

  async function startQrScanner() {
    clearError();
    if (qrStream) {
      stopQrScanner();
      return;
    }
    if (!("BarcodeDetector" in window) && typeof window.jsQR !== "function") {
      showError(t("qr_unsupported"));
      return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showError(t("qr_no_camera"));
      return;
    }
    setToolStatus(t("qr_starting"));
    try {
      qrStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      qrVideo.srcObject = qrStream;
      await qrVideo.play();
      qrPanel.hidden = false;
      setToolStatus("");
      qrRafId = requestAnimationFrame(scanQrFrame);
    } catch {
      stopQrScanner();
      setToolStatus("");
      showError(t("qr_no_camera"));
    }
  }

  function decodeQrFromImageElement(img) {
    if (typeof window.jsQR !== "function") return null;
    const canvas = document.createElement("canvas");
    const maxDim = 1200;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = window.jsQR(imageData.data, imageData.width, imageData.height);
    return code && code.data ? code.data.trim() : null;
  }

  function loadImageFromFile(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        URL.revokeObjectURL(url);
        resolve(img);
      };
      img.onerror = (err) => {
        URL.revokeObjectURL(url);
        reject(err);
      };
      img.src = url;
    });
  }

  async function processImageFile(file) {
    if (!file || !file.type.startsWith("image/")) return;
    clearError();
    stopQrScanner();
    if (ocrUploadBtn) ocrUploadBtn.disabled = true;
    setToolStatus(t("ocr_reading"));

    try {
      const img = await loadImageFromFile(file);
      const qrText = decodeQrFromImageElement(img);
      if (qrText) {
        submitExtractedText(qrText, t("qr_detected"));
        return;
      }

      if (!window.Tesseract || typeof window.Tesseract.recognize !== "function") {
        showError(t("ocr_unavailable"));
        setToolStatus("");
        return;
      }

      const result = await window.Tesseract.recognize(file, "eng", {
        logger: (msg) => {
          if (msg && msg.status === "recognizing text" && typeof msg.progress === "number") {
            setToolStatus(t("ocr_progress", Math.round(msg.progress * 100)));
          }
        },
      });
      const text = (result?.data?.text || "").trim();
      if (!text) {
        setToolStatus("");
        showError(t("ocr_empty"));
        return;
      }
      submitExtractedText(text, t("ocr_done"));
    } catch (error) {
      setToolStatus("");
      showError(error?.message || t("ocr_empty"));
    } finally {
      if (ocrUploadBtn) ocrUploadBtn.disabled = false;
      if (ocrFileInput) ocrFileInput.value = "";
    }
  }

  /* ---------- Boot ---------- */

  form.addEventListener("submit", analyze);
  $("clearHistoryBtn").addEventListener("click", clearHistory);

  if (qrScanBtn) qrScanBtn.addEventListener("click", startQrScanner);
  if (qrCloseBtn) qrCloseBtn.addEventListener("click", stopQrScanner);
  if (ocrUploadBtn && ocrFileInput) {
    ocrUploadBtn.addEventListener("click", () => ocrFileInput.click());
    ocrFileInput.addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) processImageFile(file);
    });
  }

  // Support pasting or dropping a screenshot directly onto the scanner form.
  document.addEventListener("paste", (event) => {
    const items = event.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) {
          event.preventDefault();
          processImageFile(file);
          break;
        }
      }
    }
  });

  form.addEventListener("dragover", (event) => {
    event.preventDefault();
    form.classList.add("drag-over");
  });
  form.addEventListener("dragleave", () => form.classList.remove("drag-over"));
  form.addEventListener("drop", (event) => {
    event.preventDefault();
    form.classList.remove("drag-over");
    const file = event.dataTransfer?.files?.[0];
    if (file && file.type.startsWith("image/")) processImageFile(file);
  });

  if (langSelect) {
    langSelect.addEventListener("change", (event) => {
      applyLanguage(event.target.value);
    });
  }

  document.addEventListener("click", (event) => {
    if (optionsMenu && optionsMenu.open && !optionsMenu.contains(event.target)) {
      optionsMenu.open = false;
    }
  });

  // Enter submits; Shift+Enter keeps a line break in a pasted message.
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  loadLanguage();
  applyLanguage(currentLang);
  loadHistory();
  loadJSON("/api/analytics")
    .then(renderAnalytics)
    .catch((error) => showError(error.message));
})();
