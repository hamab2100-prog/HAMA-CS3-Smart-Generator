import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

const Color gold = Color(0xFFD7B56D);
const Color background = Color(0xFF080A0F);
const Color panel = Color(0xFF151923);
const int maxApkBytes = 350 * 1024 * 1024;

void main() => runApp(const HamaApp());

class HamaApp extends StatelessWidget {
  const HamaApp({super.key});


  Future<void> generatePreparationPackage() async {
    final current = report;
    if (current == null || generating || analyzing) return;

    setState(() => generating = true);
    try {
      final reportData = <String, dynamic>{
        'schema_version': 1,
        'artifact_type': 'CS3_PREPARATION_PACKAGE_NOT_INSTALLABLE',
        'generator': 'HAMA CS3 Smart Generator',
        'generation_status': 'PARTIAL',
        'source_apk': {
          'file_name': current.fileName,
          'size': current.sizeLabel,
          'sha256': current.sha256,
          'archive_entries': current.entryCount,
          'dex_files': current.dexFiles,
          'resource_files': current.resourceCount,
          'asset_files': current.assetCount,
          'native_libraries': current.nativeLibraryCount,
          'android_manifest_present': current.hasManifest,
        },
        'static_indicators': current.signals,
        'limitations': [
          'This is a preparation package, not an installable Cloudstream .cs3 plugin.',
          'Static APK inspection does not confirm API endpoints, authentication, runtime behavior, or playback URLs.',
          'A real provider backend and verified runtime evidence are still required.',
          'Kotlin compilation, DEX packaging, and final Cloudstream compatibility validation have not been performed by this mobile action.',
        ],
      };
      final reportJson = const JsonEncoder.withIndent('  ').convert(reportData);
      const readme = '''
HAMA CS3 — PREPARATION PACKAGE

STATUS: PARTIAL — NOT AN INSTALLABLE .cs3 PLUGIN

This package contains the static analysis report produced from the selected APK.
It is intended as input/evidence for the next generator stage.

Not included:
- A verified app-specific provider backend.
- Confirmed API endpoints or authentication implementation.
- Working playback or stream resolution.
- A compiled Cloudstream DEX plugin.
- A final installable .cs3 archive.

Do not install or rename this ZIP as a .cs3 file.
The final plugin can be released only after evidence-backed implementation,
Kotlin/DEX compilation, packaging, and compatibility validation.
''';
      final archive = Archive();
      final reportBytes = utf8.encode(reportJson);
      final readmeBytes = utf8.encode(readme);
      archive.addFile(ArchiveFile('analysis_report.json', reportBytes.length, reportBytes));
      archive.addFile(ArchiveFile('README.txt', readmeBytes.length, readmeBytes));
      final zipBytes = ZipEncoder().encode(archive);
      if (zipBytes == null || zipBytes.isEmpty) {
        throw StateError('تعذر إنشاء ملف الحزمة');
      }

      final safeName = current.fileName
          .replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_')
          .replaceAll(RegExp(r'\.apk
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'HAMA CS3 Smart Generator',
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: background,
        colorScheme: ColorScheme.fromSeed(
          seedColor: gold,
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}

class ApkReport {
  const ApkReport({
    required this.fileName,
    required this.sizeLabel,
    required this.sha256,
    required this.entryCount,
    required this.dexFiles,
    required this.resourceCount,
    required this.assetCount,
    required this.nativeLibraryCount,
    required this.hasManifest,
    required this.signals,
  });

  final String fileName;
  final String sizeLabel;
  final String sha256;
  final int entryCount;
  final List<String> dexFiles;
  final int resourceCount;
  final int assetCount;
  final int nativeLibraryCount;
  final bool hasManifest;
  final List<String> signals;
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen>
    with SingleTickerProviderStateMixin {
  PlatformFile? selectedFile;
  ApkReport? report;
  bool analyzing = false;
  bool generating = false;
  String status = 'بانتظار اختيار ملف APK';
  late final AnimationController glowController = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1800),
  )..repeat(reverse: true);

  @override
  void dispose() {
    glowController.dispose();
    super.dispose();
  }

  Future<void> pickApk() async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['apk'],
      withData: true,
    );
    if (!mounted || result == null || result.files.isEmpty) return;

    final file = result.files.single;
    setState(() {
      selectedFile = file.bytes == null ? null : file;
      report = null;
      status = file.bytes == null
          ? 'تعذرت قراءة الملف من الجهاز'
          : file.size > maxApkBytes
              ? 'الملف أكبر من الحد المسموح (350 MB)'
              : 'تم اختيار الملف — جاهز للتحليل';
    });
  }

  Future<void> analyzeApk() async {
    final file = selectedFile;
    final Uint8List? bytes = file?.bytes;
    if (file == null || bytes == null || analyzing) return;
    if (bytes.length > maxApkBytes) {
      setState(() => status = 'الملف أكبر من الحد المسموح (350 MB)');
      return;
    }

    setState(() {
      analyzing = true;
      report = null;
      status = 'جارٍ فحص بنية الحزمة...';
    });

    await Future<void>.delayed(const Duration(milliseconds: 180));
    try {
      final archive = ZipDecoder().decodeBytes(bytes, verify: true);
      final files = archive.files.where((entry) => entry.isFile).toList();
      final dexFiles = files
          .where((entry) =>
              RegExp(r'(^|/)classes\d*\.dex$').hasMatch(entry.name))
          .toList();
      final resourceCount =
          files.where((entry) => entry.name.startsWith('res/')).length;
      final assetCount =
          files.where((entry) => entry.name.startsWith('assets/')).length;
      final nativeLibraryCount =
          files.where((entry) => entry.name.startsWith('lib/')).length;
      final hasManifest =
          files.any((entry) => entry.name == 'AndroidManifest.xml');

      final signals = <String>{};
      for (final dex in dexFiles) {
        final raw = dex.content as List<int>;
        final text = latin1.decode(raw, allowInvalid: true).toLowerCase();
        if (text.contains('movie') || text.contains('film')) {
          signals.add('مؤشرات أقسام أفلام');
        }
        if (text.contains('series') || text.contains('episode')) {
          signals.add('مؤشرات أقسام مسلسلات');
        }
        if (text.contains('channel') || text.contains('live tv')) {
          signals.add('مؤشرات بث مباشر');
        }
        if (text.contains('search')) signals.add('مؤشرات وظيفة البحث');
        if (text.contains('retrofit') ||
            text.contains('okhttp') ||
            text.contains('ktor')) {
          signals.add('مؤشرات مكتبات اتصال شبكي');
        }
      }

      if (!mounted) return;
      setState(() {
        report = ApkReport(
          fileName: file.name,
          sizeLabel: '${(bytes.length / 1048576).toStringAsFixed(2)} MB',
          sha256: sha256.convert(bytes).toString(),
          entryCount: files.length,
          dexFiles: dexFiles.map((entry) => entry.name).toList(),
          resourceCount: resourceCount,
          assetCount: assetCount,
          nativeLibraryCount: nativeLibraryCount,
          hasManifest: hasManifest,
          signals: signals.toList()..sort(),
        );
        status = 'اكتمل الفحص البنيوي الأولي';
      });
    } catch (_) {
      if (mounted) {
        setState(() => status = 'تعذر تحليل الملف: الملف تالف أو ليس APK صالحاً.');
      }
    } finally {
      if (mounted) setState(() => analyzing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Stack(
          children: [
            Positioned(
              top: -120,
              right: -100,
              child: AnimatedBuilder(
                animation: glowController,
                builder: (context, child) => Container(
                  width: 300,
                  height: 300,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: gold.withOpacity(0.025 + glowController.value * 0.035),
                  ),
                ),
              ),
            ),
            CustomScrollView(
              slivers: [
                SliverPadding(
                  padding: const EdgeInsets.fromLTRB(22, 22, 22, 32),
                  sliver: SliverList(
                    delegate: SliverChildListDelegate([
                      _buildHeader(context),
                      const SizedBox(height: 34),
                      _buildHero(),
                      const SizedBox(height: 30),
                      const _SectionTitle(
                        number: '01',
                        title: 'اختر تطبيق APK',
                        subtitle: 'حدد ملف التطبيق الحقيقي من جهازك',
                      ),
                      const SizedBox(height: 12),
                      _buildUploadCard(),
                      const SizedBox(height: 16),
                      _buildAnalyzeButton(),
                      const SizedBox(height: 28),
                      const _SectionTitle(
                        number: '02',
                        title: 'نتائج التحليل',
                        subtitle: 'تظهر تفاصيل الفحص هنا بعد اكتماله',
                      ),
                      const SizedBox(height: 12),
                      _buildResults(),
                      const SizedBox(height: 16),
                      _buildGeneratorButton(),
                      const SizedBox(height: 12),
                      _buildGeneratorNotice(),
                      const SizedBox(height: 26),
                      const Center(
                        child: Text(
                          'HAMA CS3 • SMART GENERATOR',
                          style: TextStyle(
                            color: Colors.white30,
                            fontSize: 9,
                            letterSpacing: 1.6,
                          ),
                        ),
                      ),
                    ]),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildHeader(BuildContext context) {
    return Row(
      children: [
        Container(
          width: 48,
          height: 48,
          decoration: BoxDecoration(
            gradient: const LinearGradient(
              colors: [Color(0xFFF4DFA9), gold, Color(0xFF80602E)],
            ),
            borderRadius: BorderRadius.circular(15),
          ),
          child: const Icon(Icons.hub_rounded, color: background, size: 27),
        ),
        const SizedBox(width: 13),
        const Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'HAMA CS3',
                style: TextStyle(
                  fontSize: 19,
                  fontWeight: FontWeight.w900,
                  letterSpacing: 1.8,
                ),
              ),
              Text(
                'SMART GENERATOR',
                style: TextStyle(
                  color: gold,
                  fontSize: 10,
                  letterSpacing: 2,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
        ),
        IconButton(
          onPressed: () => showAboutDialog(
            context: context,
            applicationName: 'HAMA CS3 Smart Generator',
            applicationVersion: '0.1.0',
          ),
          icon: const Icon(Icons.info_outline, color: Colors.white54),
        ),
      ],
    );
  }

  Widget _buildHero() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(26),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xFF242A35), Color(0xFF11151D), Color(0xFF21190D)],
        ),
        border: Border.all(color: gold.withOpacity(0.3)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.auto_awesome, color: gold, size: 15),
              SizedBox(width: 7),
              Text(
                'APK ANALYSIS WORKSPACE',
                style: TextStyle(
                  color: gold,
                  fontSize: 10,
                  letterSpacing: 1.5,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          const Text(
            'من تطبيق حقيقي\nإلى إضافة CS3',
            style: TextStyle(
              fontSize: 29,
              height: 1.25,
              fontWeight: FontWeight.w900,
            ),
          ),
          const SizedBox(height: 10),
          const Text(
            'ارفع ملف APK أولاً، ثم ابدأ التحليل بخطوة مستقلة. '
            'ستظهر الأدلة والنتائج في لوحة التحليل.',
            style: TextStyle(
              color: Colors.white60,
              fontSize: 12,
              height: 1.7,
            ),
          ),
          const SizedBox(height: 18),
          const Row(
            children: [
              Icon(Icons.verified_user_outlined, color: gold, size: 15),
              SizedBox(width: 6),
              Text('فحص محلي', style: TextStyle(color: Colors.white70, fontSize: 10)),
              SizedBox(width: 18),
              Icon(Icons.fact_check_outlined, color: gold, size: 15),
              SizedBox(width: 6),
              Text('نتائج واضحة', style: TextStyle(color: Colors.white70, fontSize: 10)),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildUploadCard() {
    return InkWell(
      onTap: analyzing ? null : pickApk,
      borderRadius: BorderRadius.circular(20),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 260),
        padding: const EdgeInsets.all(18),
        decoration: BoxDecoration(
          color: panel,
          borderRadius: BorderRadius.circular(20),
          border: Border.all(
            color: selectedFile == null ? Colors.white12 : gold.withOpacity(0.8),
          ),
        ),
        child: Row(
          children: [
            Container(
              width: 52,
              height: 52,
              decoration: BoxDecoration(
                color: gold.withOpacity(0.13),
                borderRadius: BorderRadius.circular(16),
              ),
              child: const Icon(Icons.cloud_upload_outlined, color: gold, size: 28),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    selectedFile?.name ?? 'رفع تطبيق APK',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800),
                  ),
                  const SizedBox(height: 5),
                  Text(
                    selectedFile == null
                        ? 'اضغط هنا لاختيار ملف APK'
                        : '${(selectedFile!.size / 1048576).toStringAsFixed(2)} MB • تم الاختيار',
                    style: const TextStyle(color: Colors.white54, fontSize: 11),
                  ),
                ],
              ),
            ),
            const Icon(Icons.arrow_forward_ios_rounded, color: gold, size: 16),
          ],
        ),
      ),
    );
  }

  Widget _buildAnalyzeButton() {
    return SizedBox(
      width: double.infinity,
      height: 56,
      child: ElevatedButton.icon(
        onPressed: selectedFile != null && !analyzing ? analyzeApk : null,
        icon: analyzing
            ? const SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(strokeWidth: 2, color: background),
              )
            : const Icon(Icons.manage_search_rounded),
        label: Text(
          analyzing ? 'جارٍ تحليل التطبيق...' : 'بدء تحليل التطبيق',
          style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 14),
        ),
        style: ElevatedButton.styleFrom(
          backgroundColor: gold,
          foregroundColor: background,
          disabledBackgroundColor: Colors.white10,
          disabledForegroundColor: Colors.white30,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(17)),
        ),
      ),
    );
  }

  Widget _buildResults() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: panel,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: Colors.white10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                analyzing
                    ? Icons.sync
                    : report != null
                        ? Icons.check_circle_outline
                        : Icons.hourglass_empty,
                color: gold,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(status, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700)),
              ),
            ],
          ),
          if (analyzing) ...[
            const SizedBox(height: 16),
            const LinearProgressIndicator(
              color: gold,
              backgroundColor: Colors.white12,
            ),
          ],
          if (report != null) ...[
            const Divider(color: Colors.white12, height: 28),
            _InfoRow('اسم الملف', report!.fileName),
            _InfoRow('حجم APK', report!.sizeLabel),
            _InfoRow('عناصر الحزمة', report!.entryCount.toString()),
            _InfoRow('ملفات DEX', report!.dexFiles.length.toString()),
            _InfoRow('ملفات الموارد', report!.resourceCount.toString()),
            _InfoRow('ملفات Assets', report!.assetCount.toString()),
            _InfoRow('مكتبات Native', report!.nativeLibraryCount.toString()),
            _InfoRow('AndroidManifest', report!.hasManifest ? 'موجود' : 'غير موجود'),
            _InfoRow('SHA-256', '${report!.sha256.substring(0, 24)}…'),
            if (report!.dexFiles.isNotEmpty) ...[
              const SizedBox(height: 12),
              const Text('ملفات DEX المكتشفة', style: TextStyle(color: gold, fontSize: 11, fontWeight: FontWeight.bold)),
              const SizedBox(height: 6),
              ...report!.dexFiles.map(
                (name) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Text(name, style: const TextStyle(color: Colors.white60, fontSize: 10)),
                ),
              ),
            ],
            const Divider(color: Colors.white12, height: 25),
            const Text('المؤشرات المكتشفة', style: TextStyle(color: gold, fontSize: 12, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            if (report!.signals.isEmpty)
              const Text('لم تظهر مؤشرات معروفة في هذا الفحص الأولي.', style: TextStyle(color: Colors.white54, fontSize: 11)),
            ...report!.signals.map(
              (signal) => Padding(
                padding: const EdgeInsets.only(bottom: 7),
                child: Row(
                  children: [
                    const Icon(Icons.check_circle_outline, color: gold, size: 15),
                    const SizedBox(width: 8),
                    Expanded(child: Text(signal, style: const TextStyle(color: Colors.white70, fontSize: 11))),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 8),
            const Text(
              'تنبيه: هذه نتائج فحص ثابت أولي، ولا تثبت وحدها عناوين API أو آليات التشغيل والمصادقة.',
              style: TextStyle(color: Colors.white38, fontSize: 10, height: 1.6),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildGeneratorNotice() {
    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: const Color(0xFF19160F),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: gold.withOpacity(0.22)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.construction_outlined, color: gold, size: 23),
          SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('مولّد CS3 — تجهيز المشروع', style: TextStyle(fontWeight: FontWeight.w800, fontSize: 12)),
                SizedBox(height: 6),
                Text(
                  'الزر أعلاه ينشئ حزمة تحضير ZIP تتضمن تقرير التحليل والقيود المعروفة. هذه ليست إضافة .cs3 قابلة للتثبيت؛ يلزم بعد ذلك تنفيذ Backend موثّق وبناء Kotlin وDEX والتحقق من توافق Cloudstream.',
                  style: TextStyle(color: Colors.white54, fontSize: 10, height: 1.6),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle({
    required this.number,
    required this.title,
    required this.subtitle,
  });

  final String number;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(number, style: const TextStyle(color: gold, fontWeight: FontWeight.w900, fontSize: 12)),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(title, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w900)),
              const SizedBox(height: 4),
              Text(subtitle, style: const TextStyle(color: Colors.white38, fontSize: 11)),
            ],
          ),
        ),
      ],
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 9),
      child: Row(
        children: [
          Expanded(child: Text(label, style: const TextStyle(color: Colors.white54, fontSize: 10))),
          Flexible(
            child: Text(
              value,
              textAlign: TextAlign.end,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: Colors.white, fontSize: 10, fontWeight: FontWeight.w700),
            ),
          ),
        ],
      ),
    );
  }
}
, caseSensitive: false), '');
      final savedPath = await FilePicker.platform.saveFile(
        dialogTitle: 'حفظ حزمة مشروع CS3 الأولية',
        fileName: 'HAMA-CS3-Preparation-$safeName.zip',
        type: FileType.custom,
        allowedExtensions: const ['zip'],
        bytes: Uint8List.fromList(zipBytes),
      );
      if (!mounted) return;
      if (savedPath == null) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('تم إلغاء حفظ الحزمة.')),
        );
      } else {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('تم إنشاء حزمة التحضير وحفظها. هذه ليست إضافة .cs3 نهائية.'),
            duration: Duration(seconds: 5),
          ),
        );
      }
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('فشل إنشاء الحزمة: $error')),
        );
      }
    } finally {
      if (mounted) setState(() => generating = false);
    }
  }

  Widget _buildGeneratorButton() {
    return SizedBox(
      width: double.infinity,
      height: 58,
      child: ElevatedButton.icon(
        onPressed: report != null && !analyzing && !generating
            ? generatePreparationPackage
            : null,
        icon: generating
            ? const SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: background,
                ),
              )
            : const Icon(Icons.archive_outlined),
        label: Text(
          generating ? 'جارٍ تجهيز حزمة CS3...' : 'تجهيز مشروع الإضافة CS3',
          style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 14),
        ),
        style: ElevatedButton.styleFrom(
          backgroundColor: const Color(0xFF252016),
          foregroundColor: gold,
          disabledBackgroundColor: Colors.white10,
          disabledForegroundColor: Colors.white30,
          side: BorderSide(color: gold.withOpacity(0.65)),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(17),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'HAMA CS3 Smart Generator',
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: background,
        colorScheme: ColorScheme.fromSeed(
          seedColor: gold,
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}

class ApkReport {
  const ApkReport({
    required this.fileName,
    required this.sizeLabel,
    required this.sha256,
    required this.entryCount,
    required this.dexFiles,
    required this.resourceCount,
    required this.assetCount,
    required this.nativeLibraryCount,
    required this.hasManifest,
    required this.signals,
  });

  final String fileName;
  final String sizeLabel;
  final String sha256;
  final int entryCount;
  final List<String> dexFiles;
  final int resourceCount;
  final int assetCount;
  final int nativeLibraryCount;
  final bool hasManifest;
  final List<String> signals;
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen>
    with SingleTickerProviderStateMixin {
  PlatformFile? selectedFile;
  ApkReport? report;
  bool analyzing = false;
  bool generating = false;
  String status = 'بانتظار اختيار ملف APK';
  late final AnimationController glowController = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1800),
  )..repeat(reverse: true);

  @override
  void dispose() {
    glowController.dispose();
    super.dispose();
  }

  Future<void> pickApk() async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['apk'],
      withData: true,
    );
    if (!mounted || result == null || result.files.isEmpty) return;

    final file = result.files.single;
    setState(() {
      selectedFile = file.bytes == null ? null : file;
      report = null;
      status = file.bytes == null
          ? 'تعذرت قراءة الملف من الجهاز'
          : file.size > maxApkBytes
              ? 'الملف أكبر من الحد المسموح (350 MB)'
              : 'تم اختيار الملف — جاهز للتحليل';
    });
  }

  Future<void> analyzeApk() async {
    final file = selectedFile;
    final Uint8List? bytes = file?.bytes;
    if (file == null || bytes == null || analyzing) return;
    if (bytes.length > maxApkBytes) {
      setState(() => status = 'الملف أكبر من الحد المسموح (350 MB)');
      return;
    }

    setState(() {
      analyzing = true;
      report = null;
      status = 'جارٍ فحص بنية الحزمة...';
    });

    await Future<void>.delayed(const Duration(milliseconds: 180));
    try {
      final archive = ZipDecoder().decodeBytes(bytes, verify: true);
      final files = archive.files.where((entry) => entry.isFile).toList();
      final dexFiles = files
          .where((entry) =>
              RegExp(r'(^|/)classes\d*\.dex$').hasMatch(entry.name))
          .toList();
      final resourceCount =
          files.where((entry) => entry.name.startsWith('res/')).length;
      final assetCount =
          files.where((entry) => entry.name.startsWith('assets/')).length;
      final nativeLibraryCount =
          files.where((entry) => entry.name.startsWith('lib/')).length;
      final hasManifest =
          files.any((entry) => entry.name == 'AndroidManifest.xml');

      final signals = <String>{};
      for (final dex in dexFiles) {
        final raw = dex.content as List<int>;
        final text = latin1.decode(raw, allowInvalid: true).toLowerCase();
        if (text.contains('movie') || text.contains('film')) {
          signals.add('مؤشرات أقسام أفلام');
        }
        if (text.contains('series') || text.contains('episode')) {
          signals.add('مؤشرات أقسام مسلسلات');
        }
        if (text.contains('channel') || text.contains('live tv')) {
          signals.add('مؤشرات بث مباشر');
        }
        if (text.contains('search')) signals.add('مؤشرات وظيفة البحث');
        if (text.contains('retrofit') ||
            text.contains('okhttp') ||
            text.contains('ktor')) {
          signals.add('مؤشرات مكتبات اتصال شبكي');
        }
      }

      if (!mounted) return;
      setState(() {
        report = ApkReport(
          fileName: file.name,
          sizeLabel: '${(bytes.length / 1048576).toStringAsFixed(2)} MB',
          sha256: sha256.convert(bytes).toString(),
          entryCount: files.length,
          dexFiles: dexFiles.map((entry) => entry.name).toList(),
          resourceCount: resourceCount,
          assetCount: assetCount,
          nativeLibraryCount: nativeLibraryCount,
          hasManifest: hasManifest,
          signals: signals.toList()..sort(),
        );
        status = 'اكتمل الفحص البنيوي الأولي';
      });
    } catch (_) {
      if (mounted) {
        setState(() => status = 'تعذر تحليل الملف: الملف تالف أو ليس APK صالحاً.');
      }
    } finally {
      if (mounted) setState(() => analyzing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Stack(
          children: [
            Positioned(
              top: -120,
              right: -100,
              child: AnimatedBuilder(
                animation: glowController,
                builder: (context, child) => Container(
                  width: 300,
                  height: 300,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: gold.withOpacity(0.025 + glowController.value * 0.035),
                  ),
                ),
              ),
            ),
            CustomScrollView(
              slivers: [
                SliverPadding(
                  padding: const EdgeInsets.fromLTRB(22, 22, 22, 32),
                  sliver: SliverList(
                    delegate: SliverChildListDelegate([
                      _buildHeader(context),
                      const SizedBox(height: 34),
                      _buildHero(),
                      const SizedBox(height: 30),
                      const _SectionTitle(
                        number: '01',
                        title: 'اختر تطبيق APK',
                        subtitle: 'حدد ملف التطبيق الحقيقي من جهازك',
                      ),
                      const SizedBox(height: 12),
                      _buildUploadCard(),
                      const SizedBox(height: 16),
                      _buildAnalyzeButton(),
                      const SizedBox(height: 28),
                      const _SectionTitle(
                        number: '02',
                        title: 'نتائج التحليل',
                        subtitle: 'تظهر تفاصيل الفحص هنا بعد اكتماله',
                      ),
                      const SizedBox(height: 12),
                      _buildResults(),
                      const SizedBox(height: 22),
                      _buildGeneratorNotice(),
                      const SizedBox(height: 26),
                      const Center(
                        child: Text(
                          'HAMA CS3 • SMART GENERATOR',
                          style: TextStyle(
                            color: Colors.white30,
                            fontSize: 9,
                            letterSpacing: 1.6,
                          ),
                        ),
                      ),
                    ]),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildHeader(BuildContext context) {
    return Row(
      children: [
        Container(
          width: 48,
          height: 48,
          decoration: BoxDecoration(
            gradient: const LinearGradient(
              colors: [Color(0xFFF4DFA9), gold, Color(0xFF80602E)],
            ),
            borderRadius: BorderRadius.circular(15),
          ),
          child: const Icon(Icons.hub_rounded, color: background, size: 27),
        ),
        const SizedBox(width: 13),
        const Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'HAMA CS3',
                style: TextStyle(
                  fontSize: 19,
                  fontWeight: FontWeight.w900,
                  letterSpacing: 1.8,
                ),
              ),
              Text(
                'SMART GENERATOR',
                style: TextStyle(
                  color: gold,
                  fontSize: 10,
                  letterSpacing: 2,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
        ),
        IconButton(
          onPressed: () => showAboutDialog(
            context: context,
            applicationName: 'HAMA CS3 Smart Generator',
            applicationVersion: '0.1.0',
          ),
          icon: const Icon(Icons.info_outline, color: Colors.white54),
        ),
      ],
    );
  }

  Widget _buildHero() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(26),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xFF242A35), Color(0xFF11151D), Color(0xFF21190D)],
        ),
        border: Border.all(color: gold.withOpacity(0.3)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.auto_awesome, color: gold, size: 15),
              SizedBox(width: 7),
              Text(
                'APK ANALYSIS WORKSPACE',
                style: TextStyle(
                  color: gold,
                  fontSize: 10,
                  letterSpacing: 1.5,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          const Text(
            'من تطبيق حقيقي\nإلى إضافة CS3',
            style: TextStyle(
              fontSize: 29,
              height: 1.25,
              fontWeight: FontWeight.w900,
            ),
          ),
          const SizedBox(height: 10),
          const Text(
            'ارفع ملف APK أولاً، ثم ابدأ التحليل بخطوة مستقلة. '
            'ستظهر الأدلة والنتائج في لوحة التحليل.',
            style: TextStyle(
              color: Colors.white60,
              fontSize: 12,
              height: 1.7,
            ),
          ),
          const SizedBox(height: 18),
          const Row(
            children: [
              Icon(Icons.verified_user_outlined, color: gold, size: 15),
              SizedBox(width: 6),
              Text('فحص محلي', style: TextStyle(color: Colors.white70, fontSize: 10)),
              SizedBox(width: 18),
              Icon(Icons.fact_check_outlined, color: gold, size: 15),
              SizedBox(width: 6),
              Text('نتائج واضحة', style: TextStyle(color: Colors.white70, fontSize: 10)),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildUploadCard() {
    return InkWell(
      onTap: analyzing ? null : pickApk,
      borderRadius: BorderRadius.circular(20),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 260),
        padding: const EdgeInsets.all(18),
        decoration: BoxDecoration(
          color: panel,
          borderRadius: BorderRadius.circular(20),
          border: Border.all(
            color: selectedFile == null ? Colors.white12 : gold.withOpacity(0.8),
          ),
        ),
        child: Row(
          children: [
            Container(
              width: 52,
              height: 52,
              decoration: BoxDecoration(
                color: gold.withOpacity(0.13),
                borderRadius: BorderRadius.circular(16),
              ),
              child: const Icon(Icons.cloud_upload_outlined, color: gold, size: 28),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    selectedFile?.name ?? 'رفع تطبيق APK',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800),
                  ),
                  const SizedBox(height: 5),
                  Text(
                    selectedFile == null
                        ? 'اضغط هنا لاختيار ملف APK'
                        : '${(selectedFile!.size / 1048576).toStringAsFixed(2)} MB • تم الاختيار',
                    style: const TextStyle(color: Colors.white54, fontSize: 11),
                  ),
                ],
              ),
            ),
            const Icon(Icons.arrow_forward_ios_rounded, color: gold, size: 16),
          ],
        ),
      ),
    );
  }

  Widget _buildAnalyzeButton() {
    return SizedBox(
      width: double.infinity,
      height: 56,
      child: ElevatedButton.icon(
        onPressed: selectedFile != null && !analyzing ? analyzeApk : null,
        icon: analyzing
            ? const SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(strokeWidth: 2, color: background),
              )
            : const Icon(Icons.manage_search_rounded),
        label: Text(
          analyzing ? 'جارٍ تحليل التطبيق...' : 'بدء تحليل التطبيق',
          style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 14),
        ),
        style: ElevatedButton.styleFrom(
          backgroundColor: gold,
          foregroundColor: background,
          disabledBackgroundColor: Colors.white10,
          disabledForegroundColor: Colors.white30,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(17)),
        ),
      ),
    );
  }

  Widget _buildResults() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: panel,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: Colors.white10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                analyzing
                    ? Icons.sync
                    : report != null
                        ? Icons.check_circle_outline
                        : Icons.hourglass_empty,
                color: gold,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(status, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700)),
              ),
            ],
          ),
          if (analyzing) ...[
            const SizedBox(height: 16),
            const LinearProgressIndicator(
              color: gold,
              backgroundColor: Colors.white12,
            ),
          ],
          if (report != null) ...[
            const Divider(color: Colors.white12, height: 28),
            _InfoRow('اسم الملف', report!.fileName),
            _InfoRow('حجم APK', report!.sizeLabel),
            _InfoRow('عناصر الحزمة', report!.entryCount.toString()),
            _InfoRow('ملفات DEX', report!.dexFiles.length.toString()),
            _InfoRow('ملفات الموارد', report!.resourceCount.toString()),
            _InfoRow('ملفات Assets', report!.assetCount.toString()),
            _InfoRow('مكتبات Native', report!.nativeLibraryCount.toString()),
            _InfoRow('AndroidManifest', report!.hasManifest ? 'موجود' : 'غير موجود'),
            _InfoRow('SHA-256', '${report!.sha256.substring(0, 24)}…'),
            if (report!.dexFiles.isNotEmpty) ...[
              const SizedBox(height: 12),
              const Text('ملفات DEX المكتشفة', style: TextStyle(color: gold, fontSize: 11, fontWeight: FontWeight.bold)),
              const SizedBox(height: 6),
              ...report!.dexFiles.map(
                (name) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Text(name, style: const TextStyle(color: Colors.white60, fontSize: 10)),
                ),
              ),
            ],
            const Divider(color: Colors.white12, height: 25),
            const Text('المؤشرات المكتشفة', style: TextStyle(color: gold, fontSize: 12, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            if (report!.signals.isEmpty)
              const Text('لم تظهر مؤشرات معروفة في هذا الفحص الأولي.', style: TextStyle(color: Colors.white54, fontSize: 11)),
            ...report!.signals.map(
              (signal) => Padding(
                padding: const EdgeInsets.only(bottom: 7),
                child: Row(
                  children: [
                    const Icon(Icons.check_circle_outline, color: gold, size: 15),
                    const SizedBox(width: 8),
                    Expanded(child: Text(signal, style: const TextStyle(color: Colors.white70, fontSize: 11))),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 8),
            const Text(
              'تنبيه: هذه نتائج فحص ثابت أولي، ولا تثبت وحدها عناوين API أو آليات التشغيل والمصادقة.',
              style: TextStyle(color: Colors.white38, fontSize: 10, height: 1.6),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildGeneratorNotice() {
    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: const Color(0xFF19160F),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: gold.withOpacity(0.22)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.construction_outlined, color: gold, size: 23),
          SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('مولّد CS3 — المرحلة التالية', style: TextStyle(fontWeight: FontWeight.w800, fontSize: 12)),
                SizedBox(height: 6),
                Text(
                  'إنشاء ملف .cs3 سيُفعّل بعد ربط نتائج التحليل بمولّد Cloudstream وتجهيز بناء Kotlin وDEX والتحقق من توافق الحزمة. لن نصدر إضافة شكلية غير قابلة للتشغيل.',
                  style: TextStyle(color: Colors.white54, fontSize: 10, height: 1.6),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle({
    required this.number,
    required this.title,
    required this.subtitle,
  });

  final String number;
  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(number, style: const TextStyle(color: gold, fontWeight: FontWeight.w900, fontSize: 12)),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(title, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w900)),
              const SizedBox(height: 4),
              Text(subtitle, style: const TextStyle(color: Colors.white38, fontSize: 11)),
            ],
          ),
        ),
      ],
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 9),
      child: Row(
        children: [
          Expanded(child: Text(label, style: const TextStyle(color: Colors.white54, fontSize: 10))),
          Flexible(
            child: Text(
              value,
              textAlign: TextAlign.end,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: Colors.white, fontSize: 10, fontWeight: FontWeight.w700),
            ),
          ),
        ],
      ),
    );
  }
}
