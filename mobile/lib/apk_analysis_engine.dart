import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'apk_binary_inspector.dart';
import 'android_manifest_engine.dart';

/// Immutable inventory from the APK ZIP container.
class ApkArchiveSnapshot {
  const ApkArchiveSnapshot(this.files);
  final List<ArchiveFile> files;
  List<ArchiveFile> get dexEntries => files
      .where((entry) => RegExp(r'(^|/)classes\d*\.dex$').hasMatch(entry.name))
      .toList(growable: false);
}

/// Engine 1: validates and inventories the APK ZIP structure.
class ApkArchiveEngine {
  static ApkArchiveSnapshot inspect(Uint8List bytes) {
    final archive = ZipDecoder().decodeBytes(bytes, verify: true);
    return ApkArchiveSnapshot(
      List.unmodifiable(archive.files.where((entry) => entry.isFile)),
    );
  }
}

class DexStaticEvidence {
  const DexStaticEvidence({
    required this.stringCount,
    required this.classCount,
    required this.strings,
    required this.dexFiles,
    required this.classDescriptors,
    required this.superDescriptors,
    required this.methodSymbols,
    required this.declaredMethodSymbols,
  });
  final int stringCount;
  final int classCount;
  final List<String> strings;
  final List<String> dexFiles;
  final List<String> classDescriptors;
  final List<String> superDescriptors;
  final List<String> methodSymbols;
  final List<String> declaredMethodSymbols;
}

/// Engine 2: parses DEX string/type/class tables using bounds-checked offsets.
class DexStaticEngine {
  static DexStaticEvidence inspect(List<ArchiveFile> files) {
    final entries = files
        .where((entry) => RegExp(r'(^|/)classes\d*\.dex$').hasMatch(entry.name))
        .toList(growable: false);
    final strings = <String>[];
    final classDescriptors = <String>[];
    final superDescriptors = <String>[];
    final methodSymbols = <String>[];
    final declaredMethodSymbols = <String>[];
    var stringCount = 0;
    var classCount = 0;
    for (final entry in entries) {
      final result = AndroidDexInspector.inspect(
        Uint8List.fromList(entry.content as List<int>),
      );
      stringCount += result.stringCount;
      classCount += result.classCount;
      strings.addAll(result.strings);
      classDescriptors.addAll(result.classDescriptors);
      superDescriptors.addAll(result.superDescriptors);
      methodSymbols.addAll(result.methodSymbols);
      declaredMethodSymbols.addAll(result.declaredMethodSymbols);
    }
    return DexStaticEvidence(
      stringCount: stringCount,
      classCount: classCount,
      strings: List.unmodifiable(strings),
      dexFiles: List.unmodifiable(entries.map((entry) => entry.name)),
      classDescriptors: List.unmodifiable(classDescriptors),
      superDescriptors: List.unmodifiable(superDescriptors),
      methodSymbols: List.unmodifiable(methodSymbols),
      declaredMethodSymbols: List.unmodifiable(declaredMethodSymbols),
    );
  }
}


/// Detects Cloudstream's structural plugin contract from DEX class definitions.
/// It reports declarations only; it does not infer endpoint or playback behavior.
class CloudstreamStructureProfile {
  const CloudstreamStructureProfile({
    required this.pluginEntryClasses,
    required this.providerClasses,
    required this.providerHooks,
    required this.registrationReferences,
  });
  final List<String> pluginEntryClasses;
  final List<String> providerClasses;
  final Map<String, List<String>> providerHooks;
  final List<String> registrationReferences;

  bool get hasPluginEntry => pluginEntryClasses.isNotEmpty;
  bool get hasMainApiProvider => providerClasses.isNotEmpty;
}

class CloudstreamStructureEngine {
  static const _pluginBase = 'Lcom/lagradost/cloudstream3/plugins/Plugin;';
  static const _mainApiBase = 'Lcom/lagradost/cloudstream3/MainAPI;';
  static const _hooks = {
    'getMainPage', 'search', 'load', 'loadLinks', 'getSupportedTypes',
    'getMainUrl', 'getName',
  };

  static CloudstreamStructureProfile inspect(DexStaticEvidence dex) {
    final plugins = <String>[];
    final providers = <String>[];
    final hooks = <String, List<String>>{};
    for (var i = 0; i < dex.classDescriptors.length; i++) {
      final name = dex.classDescriptors[i];
      final parent = dex.superDescriptors[i];
      if (parent == _pluginBase) plugins.add(name);
      if (parent == _mainApiBase) {
        providers.add(name);
        final declared = dex.declaredMethodSymbols
            .where((symbol) => symbol.startsWith('$name->'))
            .map((symbol) => symbol.substring(name.length + 2))
            .toSet();
        hooks[name] = _hooks.where(declared.contains).toList()..sort();
      }
    }
    return CloudstreamStructureProfile(
      pluginEntryClasses: List.unmodifiable(plugins),
      providerClasses: List.unmodifiable(providers),
      providerHooks: Map.unmodifiable(hooks),
      registrationReferences: List.unmodifiable(
        dex.methodSymbols.where((symbol) =>
          symbol == 'Lcom/lagradost/cloudstream3/plugins/Plugin;->registerMainAPI'),
      ),
    );
  }
}

/// Engine 3: identifies broad technology-family indicators, not runtime behavior.
class TechnologySignatureEngine {
  static List<String> detect(String corpus) {
    final value = corpus.toLowerCase();
    final found = <String>{};
    if (value.contains('okhttp')) found.add('OkHttp');
    if (value.contains('retrofit')) found.add('Retrofit');
    if (value.contains('grpc')) found.add('gRPC');
    if (value.contains('firebase')) found.add('Firebase');
    if (value.contains('androidx.compose')) found.add('Jetpack Compose');
    if (value.contains('flutter')) found.add('Flutter');
    if (value.contains('reactnative') || value.contains('com.facebook.react')) {
      found.add('React Native');
    }
    if (value.contains('unityplayer') || value.contains('com.unity3d')) {
      found.add('Unity');
    }
    if (value.contains('android.webkit') || value.contains('webview')) {
      found.add('WebView');
    }
    if (value.contains('kotlin.jvm')) found.add('Kotlin');
    return found.toList()..sort();
  }
}

/// Engine 4: classifies content-domain words as leads only.
class ContentCapabilityEngine {
  static List<String> detect(String corpus) {
    final value = corpus.toLowerCase();
    final found = <String>{};
    if (value.contains('movie') || value.contains('film')) {
      found.add('مؤشرات أقسام أفلام');
    }
    if (value.contains('series') || value.contains('episode')) {
      found.add('مؤشرات أقسام مسلسلات');
    }
    if (value.contains('channel') || value.contains('live tv')) {
      found.add('مؤشرات بث مباشر');
    }
    if (value.contains('search')) found.add('مؤشرات وظيفة البحث');
    return found.toList()..sort();
  }
}

/// Result of the offline analysis pipeline. All detected signals remain unconfirmed leads.
class ApkInspection {
  const ApkInspection({
    required this.entryCount,
    required this.dexFiles,
    required this.resources,
    required this.assets,
    required this.nativeLibraries,
    required this.hasManifest,
    required this.manifestDecoded,
    required this.signals,
    required this.technologies,
    required this.packageName,
    required this.versionCode,
    required this.versionName,
    required this.applicationLabel,
    required this.permissions,
    required this.activities,
    required this.cloudstreamProfile,
  });
  final int entryCount;
  final List<String> dexFiles;
  final int resources;
  final int assets;
  final int nativeLibraries;
  final bool hasManifest;
  final bool manifestDecoded;
  final List<String> signals;
  final List<String> technologies;
  final String? packageName;
  final String? versionCode;
  final String? versionName;
  final String? applicationLabel;
  final List<String> permissions;
  final List<String> activities;
  final CloudstreamStructureProfile cloudstreamProfile;
}

/// Orchestrates the independent engines in a deterministic offline pipeline.
class ApkAnalysisEngine {
  static ApkInspection inspect(Uint8List bytes) {
    final archive = ApkArchiveEngine.inspect(bytes);
    final files = archive.files;
    final dex = DexStaticEngine.inspect(files);
    final manifestEntries = files.where((entry) => entry.name == 'AndroidManifest.xml');
    AndroidManifestInspection? manifest;
    var manifestDecodeFailed = false;
    if (manifestEntries.isNotEmpty) {
      try {
        manifest = AndroidManifestEngine.inspect(
          Uint8List.fromList(manifestEntries.first.content as List<int>),
        );
      } on FormatException {
        manifestDecodeFailed = true;
      }
    }
    final cloudstreamProfile = CloudstreamStructureEngine.inspect(dex);
    final corpus = dex.strings.join(' ').toLowerCase();
    final technologies = TechnologySignatureEngine.detect(corpus);
    final capabilities = ContentCapabilityEngine.detect(corpus);
    final signals = <String>{
      ...capabilities,
      'سلاسل DEX المقروءة: ${dex.stringCount}',
      'تعريفات الأصناف في DEX: ${dex.classCount}',
      'معرّفات الدوال في DEX: ${dex.methodSymbols.length}',
    };
    if (dex.superDescriptors.contains('Lcom/lagradost/cloudstream3/MainAPI;')) {
      signals.add('مؤشر وراثة Cloudstream MainAPI');
    }
    if (dex.superDescriptors.contains('Lcom/lagradost/cloudstream3/plugins/Plugin;')) {
      signals.add('مؤشر مدخل Cloudstream Plugin');
    }
    final methodNames = dex.declaredMethodSymbols.toSet();
    for (final hook in ['getMainPage', 'search', 'load', 'loadLinks']) {
      if (methodNames.any((symbol) => symbol.endsWith('->$hook'))) {
        signals.add('دالة معلنة تحمل اسم Cloudstream: $hook');
      }
    }
    if (cloudstreamProfile.hasPluginEntry) {
      signals.add('تم العثور على صنف يرث من Cloudstream Plugin');
    }
    if (cloudstreamProfile.hasMainApiProvider) {
      signals.add('تم العثور على Provider يرث من Cloudstream MainAPI');
    }
    if (manifestDecodeFailed) {
      signals.add('تعذر فك AndroidManifest binary XML');
    } else if (manifest != null) {
      signals.add('تم فك AndroidManifest واستخراج بيانات التطبيق');
    }
    if (technologies.isNotEmpty) {
      signals.add('مؤشرات تقنيات: $technologies');
    }
    return ApkInspection(
      entryCount: files.length,
      dexFiles: dex.dexFiles,
      resources: files.where((entry) => entry.name.startsWith('res/')).length,
      assets: files.where((entry) => entry.name.startsWith('assets/')).length,
      nativeLibraries: files.where((entry) => entry.name.startsWith('lib/')).length,
      hasManifest: manifestEntries.isNotEmpty,
      manifestDecoded: manifest != null,
      signals: List.unmodifiable(signals.toList()..sort()),
      technologies: List.unmodifiable(technologies),
      packageName: manifest?.packageName,
      versionCode: manifest?.versionCode,
      versionName: manifest?.versionName,
      applicationLabel: manifest?.applicationLabel,
      permissions: manifest?.permissions ?? const [],
      activities: manifest?.activities ?? const [],
      cloudstreamProfile: cloudstreamProfile,
    );
  }
}
