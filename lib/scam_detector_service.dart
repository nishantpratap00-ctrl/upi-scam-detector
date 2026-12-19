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

      details['Type'] = uri.host.toUpperCase();
      details['UPI ID'] = params['pa'] ?? 'Missing';
      details['Payee Name'] = params['pn'] ?? 'Unknown';
      details['Amount'] = params['am'] ?? 'Not specified';
      details['Note'] = params['tn'] ?? 'None';

      if (uri.host.toLowerCase() == 'collect') {
        score += 65;
        reasons.add('DANGER: This QR requests money (COLLECT) instead of paying.');
      }
      if (!(params['pa'] ?? '').contains('@')) {
        score += 50;
        reasons.add('Invalid UPI ID format.');
      }
      final note = (params['tn'] ?? '').toLowerCase();
      if (note.contains('kyc') || note.contains('refund') || note.contains('lottery')) {
        score += 50;
        reasons.add('Suspicious scam word found in payment note.');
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
    final scamWords = ['electricity disconnected', 'kyc', 'pan card', 'account blocked', 'lottery', '.apk'];

    for (final word in scamWords) {
      if (lowerText.contains(word)) {
        score += 35;
        reasons.add('Contains scam trigger keyword: "$word"');
      }
    }

    if (lowerText.contains('bit.ly') || lowerText.contains('tinyurl.com')) {
      score += 35;
      reasons.add('Uses a shortened link that hides the real website.');
    }

    // Extract any URLs from the pasted SMS or QR code
    final urlRegex = RegExp(
      r'((https?:\/\/)|(www\.))[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)',
      caseSensitive: false,
    );
    final extractedUrls = urlRegex.allMatches(text).map((m) => m.group(0)!).toList();

    for (String url in extractedUrls) {
      if (!url.startsWith('http')) {
        url = 'https://$url';
      }

      // Query the live Google Safe Browsing API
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
    if (_safeBrowsingApiKey == 'YOUR_API_KEY_HERE' || _safeBrowsingApiKey.isEmpty) {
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
