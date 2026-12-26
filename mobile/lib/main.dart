import 'dart:convert';
import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'apk_analysis_engine.dart';

const gold = Color(0xFFD7B56D);
const bg = Color(0xFF080A0F);
const panel = Color(0xFF151923);
const maxApkBytes = 350 * 1024 * 1024;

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

class ApkReport {
  const ApkReport({required this.fileName, required this.size, required this.sha,
    required this.entries, required this.dex, required this.resources,
    required this.assets, required this.nativeLibs, required this.manifest,
    required this.signals, required this.manifestDecoded, required this.packageName, required this.versionName,
    required this.versionCode, required this.applicationLabel,
    required this.permissions, required this.activities,
    required this.pluginEntryClasses, required this.providerClasses,
    required this.providerHooks, required this.registrationReferences});
  final String fileName, size, sha;
  final int entries, resources, assets, nativeLibs;
  final List<String> dex, signals, permissions, activities;
  final List<String> pluginEntryClasses, providerClasses, registrationReferences;
  final Map<String, List<String>> providerHooks;
  final bool manifest;
  final bool manifestDecoded;
  final String? packageName, versionName, versionCode, applicationLabel;
}
class EvidencePackage {
  const EvidencePackage(this.name, this.bytes);
  final String name;
  final Uint8List bytes;
}

class UploadPage extends StatefulWidget {
  const UploadPage({super.key});
  @override
  State<UploadPage> createState() => _UploadPageState();
}
class _UploadPageState extends State<UploadPage> {
  PlatformFile? file;
  String status = 'بانتظار اختيار ملف APK';
  Future<void> pick() async {
    final result = await FilePicker.platform.pickFiles(type: FileType.custom,
      allowedExtensions: const ['apk'], withData: true);
    if (!mounted || result == null || result.files.isEmpty) return;
    final picked = result.files.single;
    setState(() {
      file = picked.bytes != null && picked.size <= maxApkBytes ? picked : null;
      status = picked.bytes == null ? 'تعذرت قراءة الملف' :
        picked.size > maxApkBytes ? 'حجم الملف يتجاوز 350 MB' : 'تم اختيار الملف بنجاح';
    });
  }
  void begin() {
    final selected = file;
    if (selected == null) return;
    Navigator.push(context, MaterialPageRoute<void>(
      builder: (_) => AnalysisPage(file: selected)));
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
          Text('من تطبيق حقيقي\\nإلى إضافة CS3', style: TextStyle(fontSize: 29, height: 1.25, fontWeight: FontWeight.w900)),
          SizedBox(height: 10),
          Text('اختر ملف APK للانتقال إلى مساحة التحليل والتحويل. لكل مرحلة شريط تقدم مستقل.',
            style: TextStyle(color: Colors.white60, fontSize: 12, height: 1.7)),
        ])),
      const SizedBox(height: 30),
      const _Section(number: '01', title: 'رفع التطبيق', subtitle: 'اختر ملف APK من ذاكرة الهاتف'),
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
        label: const Text('بدء التحليل والتحويل', style: TextStyle(fontWeight: FontWeight.w900)),
        style: ElevatedButton.styleFrom(backgroundColor: gold, foregroundColor: bg,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16))))),
      const SizedBox(height: 30),
      const Center(child: Text('HAMA CS3 • SMART GENERATOR',
        style: TextStyle(color: Colors.white30, fontSize: 9, letterSpacing: 1.6))),
    ])));
}

class AnalysisPage extends StatefulWidget {
  const AnalysisPage({super.key, required this.file});
  final PlatformFile file;
  @override
  State<AnalysisPage> createState() => _AnalysisPageState();
}
class _AnalysisPageState extends State<AnalysisPage> {
  ApkReport? report;
  EvidencePackage? evidence;
  double analysis = 0, conversion = 0;
  String analysisText = 'بدء الفحص...', conversionText = 'بانتظار اكتمال التحليل';
  bool busy = false, converting = false;
  String? error;
  @override
  void initState() { super.initState(); WidgetsBinding.instance.addPostFrameCallback((_) => runAnalysis()); }

  Future<void> runAnalysis() async {
    final bytes = widget.file.bytes;
    if (bytes == null || busy || report != null) return;
    setState(() { busy = true; analysis = .02; analysisText = 'التحقق من ملف APK'; });
    try {
      if (bytes.length > maxApkBytes) throw StateError('حجم الملف أكبر من 350 MB');
      setState(() { analysis = .18; analysisText = 'فحص بنية APK وملفات DEX'; });
      final inspection = ApkAnalysisEngine.inspect(bytes);
      setState(() { analysis = .88; analysisText = 'اكتمل تشغيل محركات التحليل البنيوي'; });
      final result = ApkReport(
        fileName: widget.file.name,
        size: (bytes.length / 1048576).toStringAsFixed(2) + ' MB',
        sha: sha256.convert(bytes).toString(),
        entries: inspection.entryCount,
        dex: inspection.dexFiles,
        resources: inspection.resources,
        assets: inspection.assets,
        nativeLibs: inspection.nativeLibraries,
        manifest: inspection.hasManifest,
        manifestDecoded: inspection.manifestDecoded,
        signals: inspection.signals,
        packageName: inspection.packageName,
        versionCode: inspection.versionCode,
        versionName: inspection.versionName,
        applicationLabel: inspection.applicationLabel,
        permissions: inspection.permissions,
        activities: inspection.activities,
        pluginEntryClasses: inspection.cloudstreamProfile.pluginEntryClasses,
        providerClasses: inspection.cloudstreamProfile.providerClasses,
        providerHooks: inspection.cloudstreamProfile.providerHooks,
        registrationReferences: inspection.cloudstreamProfile.registrationReferences,
      );
      if (!mounted) return;
      setState(() { report = result; analysis = 1; analysisText = 'اكتمل الفحص البنيوي الأولي'; busy = false; });
      await prepareEvidence(result);
    } catch (e) {
      if (!mounted) return;
      setState(() { error = 'تعذر تحليل الملف: ' + e.toString(); analysisText = 'فشل التحليل'; busy = false; });
    }
  }

  Future<void> prepareEvidence(ApkReport r) async {
    // Evidence ZIP only. This is deliberately not represented as a .cs3 plugin.
    setState(() { converting = true; conversion = .05; conversionText = 'إعداد تقرير التحليل للمولّد'; });
    try {
      final data = <String, dynamic>{
        'schema_version': 1,
        'artifact_type': 'CS3_PREPARATION_EVIDENCE_NOT_INSTALLABLE',
        'generation_status': 'PARTIAL',
        'source_apk': {
          'file_name': r.fileName,
          'size': r.size,
          'sha256': r.sha,
          'package_name': r.packageName,
          'application_label': r.applicationLabel,
          'version_name': r.versionName,
          'version_code': r.versionCode,
          'archive_entries': r.entries,
          'dex_files': r.dex,
          'resource_files': r.resources,
          'asset_files': r.assets,
          'native_libraries': r.nativeLibs,
          'manifest_present': r.manifest,
          'manifest_decoded': r.manifestDecoded,
          'permissions': r.permissions,
          'activities': r.activities,
          'cloudstream_structure': {
            'plugin_entry_classes': r.pluginEntryClasses,
            'main_api_provider_classes': r.providerClasses,
            'provider_declared_hooks': r.providerHooks,
            'registration_method_references': r.registrationReferences,
            'status': r.pluginEntryClasses.isNotEmpty && r.providerClasses.isNotEmpty
                ? 'STRUCTURE_PRESENT'
                : 'STRUCTURE_NOT_CONFIRMED',
          },
        },
        'static_indicators': r.signals,
        'limitations': ['Not an installable Cloudstream .cs3 plugin.',
          'No verified provider backend or runtime behavior.',
          'Kotlin compilation, DEX packaging and Cloudstream validation are incomplete.']
      };
      setState(() { conversion = .4; conversionText = 'تجميع تقرير التحليل'; });
      final zip = Archive();
      final json = utf8.encode(const JsonEncoder.withIndent('  ').convert(data));
      final readme = utf8.encode('''HAMA CS3 PREPARATION EVIDENCE\nPARTIAL — NOT AN INSTALLABLE .cs3 PLUGIN.\nContains static APK analysis only. Provider backend and Kotlin/DEX build are pending.''');
      zip.addFile(ArchiveFile('analysis_report.json', json.length, json));
      zip.addFile(ArchiveFile('README.txt', readme.length, readme));
      setState(() { conversion = .78; conversionText = 'ضغط الحزمة والتحقق من سلامتها'; });
      final encoded = ZipEncoder().encode(zip);
      if (encoded.isEmpty) throw StateError('فشل إنشاء الأرشيف');
      final verified = ZipDecoder().decodeBytes(encoded);
      if (verified.files.length != 2) throw StateError('فشل التحقق من محتويات الأرشيف');
      if (!mounted) return;
      final safe = r.fileName.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
      setState(() {
        evidence = EvidencePackage('HAMA-CS3-Evidence-' + safe + '.zip', Uint8List.fromList(encoded));
        conversion = 1; converting = false;
        conversionText = 'اكتملت حزمة الأدلة فقط — بناء إضافة CS3 لم يكتمل';
      });
    } catch (e) {
      if (!mounted) return;
      setState(() { converting = false; conversionText = 'فشل تجهيز الأدلة: ' + e.toString(); });
    }
  }

  void openDownload() {
    if (report == null || evidence == null) return;
    Navigator.push(context, MaterialPageRoute<void>(
      builder: (_) => DownloadPage(report: report!, evidence: evidence!)));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(backgroundColor: bg, foregroundColor: gold,
      title: const Text('التحليل والتحويل', style: TextStyle(fontWeight: FontWeight.w800))),
    body: ListView(padding: const EdgeInsets.all(20), children: [
      const _Section(number: '02', title: 'التحليل والتحويل', subtitle: 'كل عملية لها تقدم مستقل'),
      const SizedBox(height: 18),
      _Progress(title: 'تقدم التحليل', value: analysis, status: analysisText, active: busy),
      const SizedBox(height: 14),
      _Progress(title: 'تقدم تجهيز الحزمة', value: conversion, status: conversionText, active: converting),
      if (error != null) ...[const SizedBox(height: 14), _Notice(text: error!, warning: true)],
      if (report != null) ...[const SizedBox(height: 18), _Report(report: report!)],
      if (evidence != null) ...[
        const SizedBox(height: 16),
        const _Notice(text: 'تنبيه: الناتج الحالي ZIP لتقرير الأدلة، وليس ملف .cs3 قابلاً للتثبيت. لم يكتمل بعد بناء Provider وKotlin/DEX والتحقق من توافق Cloudstream.', warning: true),
        const SizedBox(height: 16),
        SizedBox(height: 56, child: ElevatedButton.icon(
          onPressed: openDownload, icon: const Icon(Icons.arrow_forward),
          label: const Text('الانتقال إلى صفحة التحميل'),
          style: ElevatedButton.styleFrom(backgroundColor: gold, foregroundColor: bg))),
      ],
    ]),
  );
}

class DownloadPage extends StatelessWidget {
  const DownloadPage({super.key, required this.report, required this.evidence});
  final ApkReport report;
  final EvidencePackage evidence;
  Future<void> save(BuildContext context) async {
    final path = await FilePicker.platform.saveFile(dialogTitle: 'حفظ حزمة أدلة HAMA CS3',
      fileName: evidence.name, type: FileType.custom, allowedExtensions: const ['zip'],
      bytes: evidence.bytes);
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(path == null ? 'تم إلغاء الحفظ' : 'تم حفظ حزمة الأدلة')));
  }
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(backgroundColor: bg, foregroundColor: gold,
      title: const Text('التحميل', style: TextStyle(fontWeight: FontWeight.w800))),
    body: ListView(padding: const EdgeInsets.all(22), children: [
      const _Section(number: '03', title: 'صفحة التحميل', subtitle: 'ملف ناتج الفحص'),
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
          const Text('حزمة أدلة التحليل', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w900)),
          const SizedBox(height: 8),
          Text(report.fileName, textAlign: TextAlign.center, style: const TextStyle(color: Colors.white70, fontSize: 12)),
          const SizedBox(height: 8),
          Text(evidence.name, textAlign: TextAlign.center, style: const TextStyle(color: gold, fontSize: 11)),
          const SizedBox(height: 18),
          const _Notice(text: 'هذا ZIP يحتوي تقرير التحليل فقط، وليس إضافة .cs3. لن نغيّر امتداده أو نقدمه كإضافة مكتملة.', warning: true),
          const SizedBox(height: 20),
          SizedBox(width: double.infinity, height: 56,
            child: ElevatedButton.icon(onPressed: () => save(context),
              icon: const Icon(Icons.download), label: const Text('تحميل حزمة الأدلة إلى الهاتف'),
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
  final ApkReport report;
  @override
  Widget build(BuildContext context) => Container(padding: const EdgeInsets.all(18),
    decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(20), border: Border.all(color: Colors.white10)),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Row(children: [Icon(Icons.fact_check_outlined, color: gold), SizedBox(width: 10),
        Text('نتائج الفحص البنيوي', style: TextStyle(fontWeight: FontWeight.w900))]),
      const Divider(color: Colors.white12, height: 28),
      _Info('اسم الملف', report.fileName), _Info('حجم APK', report.size),
      _Info('اسم التطبيق', report.applicationLabel ?? 'غير متاح'),
      _Info('Package ID', report.packageName ?? 'غير متاح'),
      _Info('الإصدار', report.versionName ?? 'غير متاح'),
      _Info('Version Code', report.versionCode ?? 'غير متاح'),
      _Info('عناصر الحزمة', report.entries.toString()), _Info('ملفات DEX', report.dex.length.toString()),
      _Info('ملفات الموارد', report.resources.toString()), _Info('ملفات Assets', report.assets.toString()),
      _Info('مكتبات Native', report.nativeLibs.toString()),
      _Info('AndroidManifest', report.manifest
          ? (report.manifestDecoded ? 'موجود ومفكوك' : 'موجود دون فك')
          : 'غير موجود'),
      _Info('الصلاحيات', report.permissions.length.toString()),
      _Info('مكونات Activity', report.activities.length.toString()),
      _Info('Cloudstream Plugin', report.pluginEntryClasses.isEmpty
          ? 'غير مكتشف' : report.pluginEntryClasses.length.toString()),
      _Info('Cloudstream MainAPI', report.providerClasses.isEmpty
          ? 'غير مكتشف' : report.providerClasses.length.toString()),
      _Info('دوال Provider المعلنة', report.providerHooks.values
          .fold<int>(0, (sum, hooks) => sum + hooks.length).toString()),
      _Info('SHA-256', report.sha.substring(0, 24) + '…'),
      const SizedBox(height: 12),
      const Text('المؤشرات المكتشفة', style: TextStyle(color: gold, fontWeight: FontWeight.w800)),
      const SizedBox(height: 8),
      if (report.signals.isEmpty) const Text('لم تظهر مؤشرات معروفة في الفحص الأولي.', style: TextStyle(color: Colors.white54)),
      ...report.signals.map((s) => Padding(padding: const EdgeInsets.only(bottom: 7),
        child: Row(children: [const Icon(Icons.check_circle_outline, color: gold, size: 15),
          const SizedBox(width: 8), Expanded(child: Text(s, style: const TextStyle(color: Colors.white70, fontSize: 11)))]))),
      const SizedBox(height: 8),
      const Text('هذه نتائج فحص ثابت أولي ولا تثبت وحدها عناوين API أو آليات التشغيل والمصادقة.',
        style: TextStyle(color: Colors.white38, fontSize: 10, height: 1.6)),
    ]));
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
