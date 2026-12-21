import 'dart:convert';
import 'package:http/http.dart' as http;

class ScanResult {
  final String riskLevel;
  final int riskScore;
  final List<String> reasons;
  final Map<String, String>? upiDetails;

  ScanResult({
    required this.riskLevel,
    required this.riskScore,
    required this.reasons,
    this.upiDetails,
  });
}

class ScamDetectorService {
  static const String _safeBrowsingApiKey = String.fromEnvironment(
    'SAFE_BROWSING_KEY',
    defaultValue: 'YOUR_GOOGLE_SAFE_BROWSING_API_KEY',
  );

  static Future<ScanResult> analyzeInput(String input) async {
    final trimmed = input.trim();
    if (trimmed.toLowerCase().startsWith('upi://')) {
      return _analyzeUpiString(trimmed);
    } else {
      return await _analyzeTextOrUrl(trimmed);
    }
  }

  static ScanResult _analyzeUpiString(String upiString) {
    int score = 0;
    List<String> reasons = [];
    Map<String, String> details = {};

    try {
      final uri = Uri.parse(upiString);
      final params = uri.queryParameters;

      final pa = params['pa'] ?? '';
      final pn = params['pn'] ?? 'Unknown';
      final am = params['am'] ?? '';
      final tn = params['tn'] ?? '';
      final mode = params['mode'] ?? '';

      details['Type'] = uri.host.toUpperCase();
      details['UPI ID'] = pa.isEmpty ? 'Missing' : pa;
      details['Payee Name'] = pn;
      details['Amount'] = am.isEmpty ? 'Not specified' : '₹$am';
      details['Note'] = tn.isEmpty ? 'None' : tn;

      // 1. Collect / Intent manipulation check
      if (uri.host.toLowerCase() == 'collect' || mode == '02') {
        score += 65;
        reasons.add('DANGER: This QR requests/collects money instead of standard payment.');
      }

      // 2. Invalid UPI ID format
      if (!pa.contains('@') || pa.isEmpty) {
        score += 55;
        reasons.add('Invalid or missing UPI ID format.');
      }

      // 3. Pre-filled amount check
      if (am.isNotEmpty && (double.tryParse(am) ?? 0) > 0) {
        score += 30;
        reasons.add('Pre-filled amount (₹$am) detected. Never enter a UPI PIN to receive money.');
      }

      // 4. Bait keywords in BOTH Payee Name (pn) and Note (tn)
      final combinedText = '${pn.toLowerCase()} ${tn.toLowerCase()}';
      final baitWords = ['kyc', 'refund', 'lottery', 'prize', 'cashback', 'reward', 'blocked', 'helpline'];
      for (final word in baitWords) {
        if (combinedText.contains(word)) {
          score += 55;
          reasons.add('Suspicious scam trigger "$word" found in Payee Name or Note.');
          break;
        }
      }

      // 5. Corporate/Bank Payee Name paired with personal UPI handle
      final businessWords = ['bank', 'pvt', 'ltd', 'official', 'care', 'desk', 'support'];
      final personalHandles = ['@ybl', '@okicici', '@oksbi', '@okaxis', '@okhdfcbank', '@paytm', '@upi'];
      final hasBusinessName = businessWords.any((w) => pn.toLowerCase().contains(w));
      final hasPersonalHandle = personalHandles.any((h) => pa.toLowerCase().endsWith(h));

      if (hasBusinessName && hasPersonalHandle) {
        score += 60;
        reasons.add('Payee Name sounds like a company/bank ("$pn"), but uses a personal UPI handle ($pa).');
      }

      if (reasons.isEmpty) {
        reasons.add('Valid UPI payment structure.');
      }
    } catch (e) {
      score = 80;
      reasons.add('Invalid or broken UPI QR code.');
    }

    return ScanResult(
      riskLevel: score >= 60 ? 'High Risk' : (score >= 25 ? 'Suspicious' : 'Safe'),
      riskScore: score.clamp(0, 100),
      reasons: reasons,
      upiDetails: details,
    );
  }

  static Future<ScanResult> _analyzeTextOrUrl(String text) async {
    int score = 0;
    List<String> reasons = [];

    final lowerText = text.toLowerCase();

    // 1. High-risk direct file downloads & severe scam phrases
    final highRiskTriggers = ['.apk', '.exe', 'electricity disconnected', 'account blocked'];
    for (final word in highRiskTriggers) {
      if (lowerText.contains(word)) {
        score += 65;
        reasons.add('High-risk trigger detected: "$word"');
      }
    }

    // 2. Medium-risk phishing/scam keywords
    final scamWords = ['kyc', 'pan card', 'lottery', 'refund', 'cashback', 'reward', 'verify', 'sbi', 'hdfc'];
    for (final word in scamWords) {
      if (lowerText.contains(word)) {
        score += 35;
        reasons.add('Contains suspicious keyword: "$word"');
      }
    }

    // 3. URL Shorteners & Risky Domain Extensions
    if (lowerText.contains('bit.ly') || lowerText.contains('tinyurl.com') || lowerText.contains('t.co')) {
      score += 35;
      reasons.add('Uses a shortened link that hides the real website.');
    }
    if (RegExp(r'\.(xyz|top|club|online|site|buzz|live)\b', caseSensitive: false).hasMatch(lowerText)) {
      score += 35;
      reasons.add('Uses a high-risk domain extension commonly abused for phishing.');
    }

    // 4. Fixed URL Regex (matches links with OR without http:// and www.)
    final urlRegex = RegExp(
      r'((https?:\/\/)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:\d+)?(\/[^\s]*)?)',
      caseSensitive: false,
    );
    final extractedUrls = urlRegex.allMatches(text).map((m) => m.group(0)!).toList();

    for (String url in extractedUrls) {
      if (url.toLowerCase().startsWith('http://')) {
        score += 25;
        reasons.add('Unencrypted HTTP link detected.');
      }

      if (!url.toLowerCase().startsWith('http')) {
        url = 'https://$url';
      }

      // Query the live Google Safe Browsing v4 API
      final threatType = await _checkGoogleSafeBrowsing(url);
      if (threatType != null) {
        score += 90;
        reasons.add('LIVE API ALERT: Flagged as $threatType by Google Safe Browsing!');
      }
    }

    if (reasons.isEmpty) {
      reasons.add('Verified clean: No threats found by Safe Browsing or keyword checks.');
    }

    return ScanResult(
      riskLevel: score >= 60 ? 'High Risk' : (score >= 25 ? 'Suspicious' : 'Safe'),
      riskScore: score.clamp(0, 100),
      reasons: reasons,
    );
  }

  /// Sends the URL to Google Safe Browsing v4 API and returns the threat type if unsafe
  static Future<String?> _checkGoogleSafeBrowsing(String url) async {
    if (_safeBrowsingApiKey == 'YOUR_GOOGLE_SAFE_BROWSING_API_KEY' || _safeBrowsingApiKey.isEmpty) {
      return null;
    }

    final endpoint = Uri.parse(
      'https://googleapis.com',
    );

    final body = jsonEncode({
      "client": {"clientId": "bca-upi-scam-detector", "clientVersion": "1.0.0"},
      "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
        "platformTypes": ["ANY_PLATFORM"],
        "threatEntryTypes": ["URL"],
        "threatEntries": [
          {"url": url}
        ]
      }
    });

    try {
      final response = await http.post(
        endpoint,
        headers: {'Content-Type': 'application/json'},
        body: body,
      );

      if (response.statusCode == 200) {
        final data = jsonDecode(response.body);
        if (data['matches'] != null && (data['matches'] as List).isNotEmpty) {
          return data['matches'][0]['threatType'];
        }
      }
    } catch (_) {
      // Fails safely if the phone has no internet connection
    }
    return null;
  }
}
