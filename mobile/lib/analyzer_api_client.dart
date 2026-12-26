import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;

/// Client for the separately deployed analyzer. No credentials are compiled in.
class AnalyzerApiClient {
  AnalyzerApiClient({required String baseUrl, required this.token})
      : baseUrl = baseUrl.trim().replaceFirst(RegExp(r'/+$'), '');
  final String baseUrl;
  final String token;
  Uri _uri(String path) => Uri.parse('$baseUrl$path');
  Map<String, String> get _headers => {'Authorization': 'Bearer $token'};

  Future<String> createJob(Uint8List apk, String filename) async {
    final request = http.MultipartRequest('POST', _uri('/v1/jobs'))
      ..headers.addAll(_headers)
      ..files.add(http.MultipartFile.fromBytes('file', apk, filename: filename));
    final streamed = await request.send().timeout(const Duration(minutes: 5));
    final response = await http.Response.fromStream(streamed);
    if (response.statusCode != 200) {
      throw Exception('فشل رفع APK (${response.statusCode}): ${response.body}');
    }
    final data = jsonDecode(response.body) as Map<String, dynamic>;
    final id = data['job_id'];
    if (id is! String || id.isEmpty) throw Exception('استجابة الخادم لا تحتوي رقم المهمة');
    return id;
  }

  Future<Map<String, dynamic>> getJob(String id) async {
    final response = await http.get(_uri('/v1/jobs/$id'), headers: _headers)
        .timeout(const Duration(seconds: 30));
    if (response.statusCode != 200) {
      throw Exception('تعذر قراءة حالة المهمة (${response.statusCode})');
    }
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> getReport(String id) async {
    final response = await http.get(_uri('/v1/jobs/$id/report'), headers: _headers)
        .timeout(const Duration(minutes: 2));
    if (response.statusCode != 200) {
      throw Exception('تعذر تنزيل تقرير التحليل (${response.statusCode})');
    }
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  Future<Uint8List> getArtifact(String id) async {
    final response = await http.get(_uri('/v1/jobs/$id/artifact'), headers: _headers)
        .timeout(const Duration(minutes: 2));
    if (response.statusCode != 200) {
      throw Exception('تعذر تنزيل حزمة المشروع (${response.statusCode})');
    }
    return response.bodyBytes;
  }
}
