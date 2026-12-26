import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'analyzer_api_client.dart';

const gold = Color(0xFFD7B56D);
const bg = Color(0xFF080A0F);
const panel = Color(0xFF151923);
const maxApkBytes = 250 * 1024 * 1024;

void main() => runApp(const HamaApp());

class HamaApp extends StatelessWidget {
  const HamaApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'HAMA CS3 Smart Generator',
    theme: ThemeData(brightness: Brightness.dark, scaffoldBackgroundColor: bg,
      colorScheme: ColorScheme.fromSeed(seedColor: gold, brightness: Brightness.dark),
      useMaterial3: true),
    home: const AnimatedSplashPage(),
  );
}


class AnimatedSplashPage extends StatefulWidget {
  const AnimatedSplashPage({super.key});
  @override
  State<AnimatedSplashPage> createState() => _AnimatedSplashPageState();
}
class _AnimatedSplashPageState extends State<AnimatedSplashPage>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;
  late final Animation<double> _scale;
  late final Animation<double> _fade;
  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 1700));
    _scale = CurvedAnimation(parent: _controller, curve: Curves.easeOutBack);
    _fade = CurvedAnimation(parent: _controller, curve: Curves.easeIn);
    _controller.forward();
    Future<void>.delayed(const Duration(milliseconds: 2700), () {
      if (!mounted) return;
      Navigator.of(context).pushReplacement(
        PageRouteBuilder<void>(
          transitionDuration: const Duration(milliseconds: 650),
          pageBuilder: (_, animation, __) => const UploadPage(),
          transitionsBuilder: (_, animation, __, child) =>
              FadeTransition(opacity: animation, child: child),
        ),
      );
    });
  }
  @override
  void dispose() { _controller.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => Scaffold(
    backgroundColor: bg,
    body: Center(
      child: AnimatedBuilder(
        animation: _controller,
        builder: (context, child) => Opacity(
          opacity: _fade.value,
          child: Transform.scale(scale: 0.72 + (_scale.value * 0.28), child: child),
        ),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Container(
            width: 238, height: 238, padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(120),
              boxShadow: [
                BoxShadow(color: gold.withOpacity(.24), blurRadius: 38, spreadRadius: 2),
                BoxShadow(color: const Color(0xFF8A6B36).withOpacity(.12), blurRadius: 60, spreadRadius: 4),
              ],
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(112),
              child: Image.asset('assets/hama_logo.jpg', fit: BoxFit.cover),
            ),
          ),
          const SizedBox(height: 28),
          const Text('HAMA CS3', style: TextStyle(fontSize: 25, fontWeight: FontWeight.w900, letterSpacing: 3)),
          const SizedBox(height: 7),
          const Text('SMART GENERATOR', style: TextStyle(color: gold, fontSize: 11, letterSpacing: 3)),
          const SizedBox(height: 30),
          SizedBox(width: 116, child: ClipRRect(
            borderRadius: BorderRadius.circular(9),
            child: const LinearProgressIndicator(minHeight: 3, color: gold, backgroundColor: Colors.white12),
          )),
        ]),
      ),
    ),
  );
}

class UploadPage extends StatefulWidget {
  const UploadPage({super.key});
  @override
  State<UploadPage> createState() => _UploadPageState();
}
class _UploadPageState extends State<UploadPage> {
  PlatformFile? file;
  final endpoint = TextEditingController();
  final token = TextEditingController();
  String status = 'بانتظار اختيار ملف APK';

  @override
  void dispose() {
    endpoint.dispose();
    token.dispose();
    super.dispose();
  }

  Future<void> pick() async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.custom, allowedExtensions: const ['apk'], withData: true);
    if (!mounted || result == null || result.files.isEmpty) return;
    final picked = result.files.single;
    setState(() {
      file = picked.bytes != null && picked.size <= maxApkBytes ? picked : null;
      status = picked.bytes == null ? 'تعذرت قراءة الملف' :
        picked.size > maxApkBytes ? 'حجم الملف يتجاوز 250 MB' : 'تم اختيار الملف بنجاح';
    });
  }

  void begin() {
    final selected = file;
    final base = endpoint.text.trim();
    final access = token.text.trim();
    if (selected == null || selected.bytes == null) return;
    final uri = Uri.tryParse(base);
    final localDevelopmentHost = uri != null &&
        (uri.host == 'localhost' || uri.host == '127.0.0.1' || uri.host == '10.0.2.2');
    if (uri == null || !uri.hasAuthority ||
        (uri.scheme != 'https' && !(uri.scheme == 'http' && localDevelopmentHost))) {
      setState(() => status = 'أدخل عنوان خدمة HTTPS صحيحاً (يسمح بـ localhost للتجربة فقط)');
      return;
    }
    if (access.isEmpty) {
      setState(() => status = 'أدخل رمز الوصول الذي زودك به مسؤول الخادم');
      return;
    }
    Navigator.push(context, MaterialPageRoute<void>(
      builder: (_) => AnalysisPage(file: selected, apiBase: base, accessToken: access)));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(child: ListView(padding: const EdgeInsets.all(22), children: [
      const _Header(),
      const SizedBox(height: 32),
      Container(padding: const EdgeInsets.all(22),
        decoration: BoxDecoration(borderRadius: BorderRadius.circular(25),
          gradient: const LinearGradient(colors: [Color(0xFF242A35), Color(0xFF11151D), Color(0xFF21190D)]),
          border: Border.all(color: gold.withOpacity(.3))),
        child: const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('APK TO CLOUDSTREAM WORKSPACE', style: TextStyle(color: gold, fontSize: 10, letterSpacing: 1.2)),
          SizedBox(height: 18),
          Text('من تطبيق حقيقي\nإلى مشروع إضافة CS3', style: TextStyle(fontSize: 29, height: 1.25, fontWeight: FontWeight.w900)),
          SizedBox(height: 10),
          Text('يرفع APK إلى محرك التحليل الخلفي. لا يبدأ الفحص المحلي الوهمي ولا يُعرض المشروع التمهيدي كإضافة مكتملة.',
            style: TextStyle(color: Colors.white60, fontSize: 12, height: 1.7)),
        ])),
      const SizedBox(height: 26),
      const _Section(number: '01', title: 'اتصال محرك التحليل', subtitle: 'أدخل عنوان الخادم ورمز الوصول المخصص لك'),
      const SizedBox(height: 12),
      TextField(controller: endpoint, keyboardType: TextInputType.url,
        decoration: const InputDecoration(labelText: 'عنوان الخدمة HTTPS', hintText: 'https://analyzer.example.com',
          filled: true, fillColor: panel, border: OutlineInputBorder())),
      const SizedBox(height: 12),
      TextField(controller: token, obscureText: true,
        decoration: const InputDecoration(labelText: 'رمز الوصول Bearer Token',
          filled: true, fillColor: panel, border: OutlineInputBorder())),
      const SizedBox(height: 26),
      const _Section(number: '02', title: 'رفع التطبيق', subtitle: 'اختر ملف APK من ذاكرة الهاتف'),
      const SizedBox(height: 14),
      InkWell(onTap: pick, borderRadius: BorderRadius.circular(20),
        child: Container(padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(20),
            border: Border.all(color: file == null ? Colors.white12 : gold)),
          child: Row(children: [
            const Icon(Icons.cloud_upload_outlined, color: gold, size: 36),
            const SizedBox(width: 14),
            Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(file?.name ?? 'رفع تطبيق APK', maxLines: 1, overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontWeight: FontWeight.w800)),
              const SizedBox(height: 5),
              Text(file == null ? status : (file!.size / 1048576).toStringAsFixed(2) + ' MB • تم الاختيار',
                style: const TextStyle(color: Colors.white54, fontSize: 11)),
            ])),
            const Icon(Icons.arrow_forward_ios, color: gold, size: 16),
          ]))),
      const SizedBox(height: 18),
      SizedBox(height: 56, child: ElevatedButton.icon(
        onPressed: file == null ? null : begin,
        icon: const Icon(Icons.manage_search),
        label: const Text('رفع وبدء التحليل الفعلي', style: TextStyle(fontWeight: FontWeight.w900)),
        style: ElevatedButton.styleFrom(backgroundColor: gold, foregroundColor: bg,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16))))),
      const SizedBox(height: 20),
      const _Notice(text: 'الخدمة الخلفية يجب أن تكون منشورة أولاً. لا يوجد عنوان خادم أو رمز سري مضمّن داخل التطبيق. لا تضع رمزك في مستودع GitHub.', warning: true),
      const SizedBox(height: 30),
      const Center(child: Text('HAMA CS3 • SMART GENERATOR',
        style: TextStyle(color: Colors.white30, fontSize: 9, letterSpacing: 1.6))),
    ])));
}

class AnalysisPage extends StatefulWidget {
  const AnalysisPage({super.key, required this.file, required this.apiBase, required this.accessToken});
  final PlatformFile file;
  final String apiBase;
  final String accessToken;
  @override
  State<AnalysisPage> createState() => _AnalysisPageState();
}
class _AnalysisPageState extends State<AnalysisPage> {
  Map<String, dynamic>? report;
  Uint8List? artifact;
  double analysis = 0, conversion = 0;
  String analysisText = 'بانتظار إرسال الملف إلى محرك التحليل';
  String conversionText = 'بانتظار انتهاء التحليل';
  bool busy = false, converting = false;
  String? error, jobId;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => runAnalysis());
  }

  Future<void> runAnalysis() async {
    final bytes = widget.file.bytes;
    if (bytes == null || busy || report != null) return;
    setState(() { busy = true; analysis = 0; analysisText = 'رفع APK إلى الخدمة الخلفية'; });
    try {
      final api = AnalyzerApiClient(baseUrl: widget.apiBase, token: widget.accessToken);
      final id = await api.createJob(bytes, widget.file.name);
      if (!mounted) return;
      setState(() { jobId = id; analysisText = 'تم إنشاء المهمة؛ انتظار عامل التحليل'; });
      Map<String, dynamic> state = {};
      while (true) {
        await Future<void>.delayed(const Duration(seconds: 2));
        state = await api.getJob(id);
        if (!mounted) return;
        final status = state['status']?.toString() ?? 'unknown';
        final stage = state['stage']?.toString() ?? 'queued';
        final pct = (state['progress'] is num ? (state['progress'] as num).toDouble() : 0.0);
        setState(() {
          analysis = (pct / 100).clamp(0.0, 1.0).toDouble();
          analysisText = _stageText(stage, status);
          conversion = stage == 'contract_and_scaffold' ? .5 : (status == 'completed' ? 1 : 0);
          conversionText = stage == 'contract_and_scaffold'
              ? 'إنشاء عقد Provider والتحقق من الأدلة'
              : status == 'completed' ? 'اكتمل تجهيز مشروع المصدر' : 'بانتظار انتهاء التحليل';
        });
        if (status == 'failed') {
          throw StateError(state['error']?.toString() ?? 'فشلت مهمة التحليل');
        }
        if (status == 'completed') break;
      }
      final result = await api.getReport(id);
      final package = await api.getArtifact(id);
      if (!mounted) return;
      setState(() {
        report = result;
        artifact = package;
        analysis = 1;
        conversion = 1;
        busy = false;
        converting = false;
        analysisText = 'اكتمل التحليل الخلفي';
        conversionText = 'اكتمل مشروع المصدر التمهيدي؛ ليس ملف CS3 قابلاً للتثبيت';
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        error = 'تعذر إكمال المهمة: ' + e.toString();
        busy = false;
        converting = false;
        analysisText = 'فشل التحليل الخلفي';
      });
    }
  }

  String _stageText(String stage, String status) {
    if (status == 'queued') return 'المهمة في قائمة الانتظار';
    if (stage == 'static_analysis') return 'تشغيل محركات التحليل الثابت الفعلية';
    if (stage == 'contract_and_scaffold') return 'إنشاء عقد الأدلة ومشروع Provider';
    if (status == 'completed') return 'اكتمل التحليل';
    return 'حالة المهمة: ' + status;
  }

  void openDownload() {
    if (report == null || artifact == null) return;
    Navigator.push(context, MaterialPageRoute<void>(
      builder: (_) => DownloadPage(report: report!, artifact: artifact!, jobId: jobId ?? '')));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(backgroundColor: bg, foregroundColor: gold,
      title: const Text('التحليل والتحويل', style: TextStyle(fontWeight: FontWeight.w800))),
    body: ListView(padding: const EdgeInsets.all(20), children: [
      const _Section(number: '03', title: 'التحليل والتحويل', subtitle: 'الحالة والنسب مأخوذة من مهمة الخادم'),
      const SizedBox(height: 18),
      _Progress(title: 'تقدم التحليل الخلفي', value: analysis, status: analysisText, active: busy),
      const SizedBox(height: 14),
      _Progress(title: 'تقدم تجهيز المشروع', value: conversion, status: conversionText, active: busy && conversion > 0),
      if (jobId != null) _Info('رقم المهمة', jobId!),
      if (error != null) ...[const SizedBox(height: 14), _Notice(text: error!, warning: true)],
      if (report != null) ...[const SizedBox(height: 18), _Report(report: report!)],
      if (artifact != null) ...[
        const SizedBox(height: 16),
        const _Notice(text: 'الناتج مشروع Provider تمهيدي ZIP. لا يمثل إضافة .cs3 قابلة للتثبيت أو التشغيل؛ يجب استكمال عمليات التطبيق المؤكدة ثم بناء DEX واختباره في Cloudstream.', warning: true),
        const SizedBox(height: 16),
        SizedBox(height: 56, child: ElevatedButton.icon(
          onPressed: openDownload, icon: const Icon(Icons.arrow_forward),
          label: const Text('الانتقال إلى صفحة تحميل مشروع المصدر'),
          style: ElevatedButton.styleFrom(backgroundColor: gold, foregroundColor: bg))),
      ],
    ]),
  );
}

class DownloadPage extends StatelessWidget {
  const DownloadPage({super.key, required this.report, required this.artifact, required this.jobId});
  final Map<String, dynamic> report;
  final Uint8List artifact;
  final String jobId;

  Future<void> save(BuildContext context) async {
    final path = await FilePicker.platform.saveFile(
      dialogTitle: 'حفظ مشروع HAMA CS3 التمهيدي',
      fileName: 'HAMA-CS3-PREPARATION.zip',
      type: FileType.custom, allowedExtensions: const ['zip'], bytes: artifact);
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(path == null ? 'تم إلغاء الحفظ' : 'تم حفظ مشروع المصدر التمهيدي')));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(backgroundColor: bg, foregroundColor: gold,
      title: const Text('التحميل', style: TextStyle(fontWeight: FontWeight.w800))),
    body: ListView(padding: const EdgeInsets.all(22), children: [
      const _Section(number: '04', title: 'صفحة التحميل', subtitle: 'حزمة مشروع المصدر من محرك التحليل'),
      const SizedBox(height: 24),
      Container(padding: const EdgeInsets.all(22),
        decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(24),
          border: Border.all(color: gold.withOpacity(.35))),
        child: Column(children: [
          Container(width: 92, height: 92,
            decoration: BoxDecoration(gradient: const LinearGradient(colors: [Color(0xFFF4DFA9), gold, Color(0xFF80602E)]),
              borderRadius: BorderRadius.circular(25)),
            child: const Icon(Icons.inventory_2_outlined, color: bg, size: 48)),
          const SizedBox(height: 18),
          const Text('مشروع Provider تمهيدي', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w900)),
          const SizedBox(height: 8),
          Text('Job: ' + jobId, textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.white70, fontSize: 11)),
          const SizedBox(height: 8),
          Text((artifact.length / 1048576).toStringAsFixed(2) + ' MB • ZIP',
            style: const TextStyle(color: gold, fontSize: 11)),
          const SizedBox(height: 18),
          const _Notice(text: 'هذا مشروع مصدر وليس ملف .cs3. وجود ملفات Kotlin أو نجاح إنشاء ZIP لا يثبت أن الإضافة تعمل في Cloudstream.', warning: true),
          const SizedBox(height: 20),
          SizedBox(width: double.infinity, height: 56,
            child: ElevatedButton.icon(onPressed: () => save(context),
              icon: const Icon(Icons.download), label: const Text('تحميل مشروع المصدر'),
              style: ElevatedButton.styleFrom(backgroundColor: gold, foregroundColor: bg))),
        ])),
    ]),
  );
}

class _Header extends StatelessWidget {
  const _Header();
  @override
  Widget build(BuildContext context) => Row(children: [
    Container(width: 48, height: 48,
      decoration: BoxDecoration(gradient: const LinearGradient(colors: [Color(0xFFF4DFA9), gold, Color(0xFF80602E)]),
        borderRadius: BorderRadius.circular(15)),
      child: const Icon(Icons.hub_rounded, color: bg, size: 27)),
    const SizedBox(width: 13),
    const Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('HAMA CS3', style: TextStyle(fontSize: 19, fontWeight: FontWeight.w900, letterSpacing: 1.8)),
      Text('SMART GENERATOR', style: TextStyle(color: gold, fontSize: 10, letterSpacing: 2)),
    ])),
    IconButton(onPressed: () => showAboutDialog(context: context,
      applicationName: 'HAMA CS3 Smart Generator', applicationVersion: '0.2.0'),
      icon: const Icon(Icons.info_outline, color: Colors.white54)),
  ]);
}
class _Section extends StatelessWidget {
  const _Section({required this.number, required this.title, required this.subtitle});
  final String number, title, subtitle;
  @override
  Widget build(BuildContext context) => Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
    Text(number, style: const TextStyle(color: gold, fontWeight: FontWeight.w900)),
    const SizedBox(width: 12),
    Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(title, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w900)),
      const SizedBox(height: 4),
      Text(subtitle, style: const TextStyle(color: Colors.white38, fontSize: 11)),
    ])),
  ]);
}
class _Progress extends StatelessWidget {
  const _Progress({required this.title, required this.value, required this.status, required this.active});
  final String title, status;
  final double value;
  final bool active;
  @override
  Widget build(BuildContext context) => Container(padding: const EdgeInsets.all(18),
    decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(18), border: Border.all(color: Colors.white10)),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [Expanded(child: Text(title, style: const TextStyle(fontWeight: FontWeight.w800))),
        Text((value * 100).round().toString() + '%', style: const TextStyle(color: gold, fontWeight: FontWeight.w900))]),
      const SizedBox(height: 12),
      ClipRRect(borderRadius: BorderRadius.circular(20),
        child: LinearProgressIndicator(value: value, minHeight: 9, color: gold, backgroundColor: Colors.white12)),
      const SizedBox(height: 10),
      Row(children: [
        if (active) const SizedBox(width: 13, height: 13, child: CircularProgressIndicator(strokeWidth: 2, color: gold)),
        if (active) const SizedBox(width: 8),
        Expanded(child: Text(status, style: const TextStyle(color: Colors.white60, fontSize: 11))),
      ]),
    ]));
}
class _Report extends StatelessWidget {
  const _Report({required this.report});
  final Map<String, dynamic> report;

  @override
  Widget build(BuildContext context) {
    final artifact = report['artifact'] is Map ? Map<String, dynamic>.from(report['artifact']) : <String, dynamic>{};
    final adapters = report['adapters'] is List ? (report['adapters'] as List).join(', ') : 'غير متاح';
    final findings = report['findings'] is List ? (report['findings'] as List).length : 0;
    final limitations = report['limitations'] is List ? report['limitations'] as List : const [];
    final source = report['source_report'] is Map ? Map<String, dynamic>.from(report['source_report']) : <String, dynamic>{};
    final apk = source['apk'] is Map ? Map<String, dynamic>.from(source['apk']) : <String, dynamic>{};
    return Container(padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(20), border: Border.all(color: Colors.white10)),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Row(children: [Icon(Icons.fact_check_outlined, color: gold), SizedBox(width: 10),
          Text('نتائج محرك التحليل الخلفي', style: TextStyle(fontWeight: FontWeight.w900))]),
        const Divider(color: Colors.white12, height: 28),
        _Info('نوع الملف', artifact['kind']?.toString() ?? 'غير محدد'),
        _Info('النظام', artifact['platform']?.toString() ?? 'غير محدد'),
        _Info('الحزمة', apk['package_name']?.toString() ?? 'غير مستخرج'),
        _Info('الإصدار', apk['version_name']?.toString() ?? 'غير مستخرج'),
        _Info('محركات التحليل', adapters),
        _Info('عدد النتائج', findings.toString()),
        _Info('حالة الهوية', apk.isEmpty ? 'بيانات المصدر غير متاحة' : 'معلومات ساكنة'),
        const SizedBox(height: 12),
        const Text('قيود ونتائج التحليل', style: TextStyle(color: gold, fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        if (limitations.isEmpty) const Text('لم يسجل المحرك قيوداً إضافية.', style: TextStyle(color: Colors.white54)),
        ...limitations.take(12).map((item) => Padding(padding: const EdgeInsets.only(bottom: 7),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const Icon(Icons.info_outline, color: gold, size: 15), const SizedBox(width: 8),
            Expanded(child: Text(item.toString(), style: const TextStyle(color: Colors.white70, fontSize: 11))),
          ]))),
        const SizedBox(height: 8),
        const Text('النتائج الساكنة لا تثبت وحدها سلوك الخادم أو المصادقة أو صلاحية رابط التشغيل. لا يتم تشغيل APK المرفوع.',
          style: TextStyle(color: Colors.white38, fontSize: 10, height: 1.6)),
      ]));
  }
}
class _Info extends StatelessWidget {
  const _Info(this.label, this.value);
  final String label, value;
  @override
  Widget build(BuildContext context) => Padding(padding: const EdgeInsets.only(bottom: 9),
    child: Row(children: [Expanded(child: Text(label, style: const TextStyle(color: Colors.white54, fontSize: 10))),
      Flexible(child: Text(value, textAlign: TextAlign.end, maxLines: 1, overflow: TextOverflow.ellipsis,
        style: const TextStyle(color: Colors.white, fontSize: 10, fontWeight: FontWeight.w700)))]));
}
class _Notice extends StatelessWidget {
  const _Notice({required this.text, this.warning = false});
  final String text;
  final bool warning;
  @override
  Widget build(BuildContext context) => Container(padding: const EdgeInsets.all(15),
    decoration: BoxDecoration(color: warning ? const Color(0xFF211B10) : panel,
      borderRadius: BorderRadius.circular(16), border: Border.all(color: gold.withOpacity(.3))),
    child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Icon(Icons.info_outline, color: gold, size: 20), const SizedBox(width: 10),
      Expanded(child: Text(text, style: const TextStyle(color: Colors.white70, fontSize: 11, height: 1.6))),
    ]));
}

// HAMA CS3 release build validation.
