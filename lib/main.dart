import 'package:flutter/material.dart';
import 'scam_detector_service.dart';
import 'qr_scanner_screen.dart';

void main() {
  runApp(const MaterialApp(
    debugShowCheckedModeBanner: false,
    home: ScamDetectorScreen(),
  ));
}

class ScamDetectorScreen extends StatefulWidget {
  const ScamDetectorScreen({super.key});

  @override
  State<ScamDetectorScreen> createState() => _ScamDetectorScreenState();
}

class _ScamDetectorScreenState extends State<ScamDetectorScreen> {
  final TextEditingController _controller = TextEditingController();
  ScanResult? _result;
  bool _loading = false;

  Future<void> _analyze() async {
    if (_controller.text.trim().isEmpty) return;
    setState(() => _loading = true);
    final res = await ScamDetectorService.analyzeInput(_controller.text);
    setState(() {
      _result = res;
      _loading = false;
    });
  }

  Future<void> _openQrScanner() async {
    final scannedCode = await Navigator.push<String>(
      context,
      MaterialPageRoute(builder: (context) => const QrScannerScreen()),
    );
    if (scannedCode != null && scannedCode.isNotEmpty) {
      _controller.text = scannedCode;
      _analyze();
    }
  }

  Color _getColor(String level) {
    if (level == 'High Risk') return Colors.red.shade700;
    if (level == 'Suspicious') return Colors.orange.shade800;
    return Colors.green.shade700;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('UPI & Scam Link Detector'),
        backgroundColor: Colors.indigo,
        foregroundColor: Colors.white,
      ),
      body: Padding(
        padding: const EdgeInsets.all(16.0),
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              ElevatedButton.icon(
                onPressed: _openQrScanner,
                icon: const Icon(Icons.qr_code_scanner, size: 28),
                label: const Text('Scan Payment QR Code', style: TextStyle(fontSize: 16)),
                style: ElevatedButton.styleFrom(
                  padding: const EdgeInsets.symmetric(vertical: 14),
                  backgroundColor: Colors.indigo,
                  foregroundColor: Colors.white,
                ),
              ),
              const SizedBox(height: 16),
              const Center(child: Text('— OR PASTE SMS / LINK BELOW —')),
              const SizedBox(height: 16),
              TextField(
                controller: _controller,
                maxLines: 3,
                decoration: const InputDecoration(
                  border: OutlineInputBorder(),
                  hintText: 'Paste suspicious SMS, link, or UPI text here...',
                ),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: _loading ? null : _analyze,
                icon: const Icon(Icons.search),
                label: Text(_loading ? 'Checking...' : 'Check Text / Link'),
              ),
              const SizedBox(height: 20),
              if (_result != null)
                Card(
                  color: _getColor(_result!.riskLevel).withOpacity(0.1),
                  shape: RoundedRectangleBorder(
                    side: BorderSide(color: _getColor(_result!.riskLevel), width: 2),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.all(16.0),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${_result!.riskLevel.toUpperCase()} (${_result!.riskScore}/100)',
                          style: TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.bold,
                            color: _getColor(_result!.riskLevel),
                          ),
                        ),
                        const Divider(),
                        if (_result!.upiDetails != null) ...[
                          const Text('UPI Details:', style: TextStyle(fontWeight: FontWeight.bold)),
                          ..._result!.upiDetails!.entries.map((e) => Text('• ${e.key}: ${e.value}')),
                          const Divider(),
                        ],
                        const Text('Findings:', style: TextStyle(fontWeight: FontWeight.bold)),
                        ..._result!.reasons.map((r) => Text('• $r')),
                      ],
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}
