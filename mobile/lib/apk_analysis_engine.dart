import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'apk_binary_inspector.dart';

/// Result of deterministic, offline APK inspection. Signals are leads, not runtime proof.
class ApkInspection {
  const ApkInspection({
    required this.entryCount,
    required this.dexFiles,
    required this.resources,
    required this.assets,
    required this.nativeLibraries,
    required this.hasManifest,
    required this.signals,
    required this.technologies,
  });

  final int entryCount;
  final List<String> dexFiles;
  final int resources;
  final int assets;
  final int nativeLibraries;
  final bool hasManifest;
  final List<String> signals;
  final List<String> technologies;
}

class ApkAnalysisEngine {
  static ApkInspection inspect(Uint8List bytes) {
    final archive = ZipDecoder().decodeBytes(bytes, verify: true);
    final files = archive.files.where((entry) => entry.isFile).toList();
    final dexEntries = files
        .where((entry) => RegExp(r'(^|/)classes\d*\.dex.hasMatch(entry.name))
        .toList();
    final resources = files.where((entry) => entry.name.startsWith('res/')).length;
    final assets = files.where((entry) => entry.name.startsWith('assets/')).length;
    final nativeLibraries = files.where((entry) => entry.name.startsWith('lib/')).length;
    final hasManifest = files.any((entry) => entry.name == 'AndroidManifest.xml');

    final signals = <String>{};
    final technologies = <String>{};
    var totalDexStrings = 0;
    var totalDexClasses = 0;

    for (final entry in dexEntries) {
      final inspection = AndroidDexInspector.inspect(
        Uint8List.fromList(entry.content as List<int>),
      );
      totalDexStrings += inspection.stringCount;
      totalDexClasses += inspection.classCount;
      final corpus = inspection.strings.join(' ').toLowerCase();

      if (corpus.contains('movie') || corpus.contains('film')) {
        signals.add('مؤشرات أقسام أفلام');
      }
      if (corpus.contains('series') || corpus.contains('episode')) {
        signals.add('مؤشرات أقسام مسلسلات');
      }
      if (corpus.contains('channel') || corpus.contains('live tv')) {
        signals.add('مؤشرات بث مباشر');
      }
      if (corpus.contains('search')) signals.add('مؤشرات وظيفة البحث');

      if (corpus.contains('okhttp')) technologies.add('OkHttp');
      if (corpus.contains('retrofit')) technologies.add('Retrofit');
      if (corpus.contains('grpc')) technologies.add('gRPC');
      if (corpus.contains('firebase')) technologies.add('Firebase');
      if (corpus.contains('androidx.compose')) technologies.add('Jetpack Compose');
      if (corpus.contains('flutter')) technologies.add('Flutter');
      if (corpus.contains('reactnative') || corpus.contains('com.facebook.react')) {
        technologies.add('React Native');
      }
      if (corpus.contains('unityplayer') || corpus.contains('com.unity3d')) {
        technologies.add('Unity');
      }
      if (corpus.contains('android.webkit') || corpus.contains('webview')) {
        technologies.add('WebView');
      }
      if (corpus.contains('kotlin.jvm')) technologies.add('Kotlin');
    }

    signals.add('سلاسل DEX المقروءة: $totalDexStrings');
    signals.add('تعريفات الأصناف في DEX: $totalDexClasses');
    if (technologies.isNotEmpty) {
      final sorted = technologies.toList()..sort();
      signals.add('مؤشرات تقنيات: $sorted');
    }

    return ApkInspection(
      entryCount: files.length,
      dexFiles: List.unmodifiable(dexEntries.map((entry) => entry.name)),
      resources: resources,
      assets: assets,
      nativeLibraries: nativeLibraries,
      hasManifest: hasManifest,
      signals: List.unmodifiable(signals.toList()..sort()),
      technologies: List.unmodifiable(technologies.toList()..sort()),
    );
  }
}
).hasMatch(entry.name))
        .toList();
    final resources = files.where((entry) => entry.name.startsWith('res/')).length;
    final assets = files.where((entry) => entry.name.startsWith('assets/')).length;
    final nativeLibraries = files.where((entry) => entry.name.startsWith('lib/')).length;
    final hasManifest = files.any((entry) => entry.name == 'AndroidManifest.xml');

    final signals = <String>{};
    final technologies = <String>{};
    var totalDexStrings = 0;
    var totalDexClasses = 0;

    for (final entry in dexEntries) {
      final inspection = AndroidDexInspector.inspect(
        Uint8List.fromList(entry.content as List<int>),
      );
      totalDexStrings += inspection.stringCount;
      totalDexClasses += inspection.classCount;
      final corpus = inspection.strings.join(' ').toLowerCase();

      if (corpus.contains('movie') || corpus.contains('film')) {
        signals.add('مؤشرات أقسام أفلام');
      }
      if (corpus.contains('series') || corpus.contains('episode')) {
        signals.add('مؤشرات أقسام مسلسلات');
      }
      if (corpus.contains('channel') || corpus.contains('live tv')) {
        signals.add('مؤشرات بث مباشر');
      }
      if (corpus.contains('search')) signals.add('مؤشرات وظيفة البحث');

      if (corpus.contains('okhttp')) technologies.add('OkHttp');
      if (corpus.contains('retrofit')) technologies.add('Retrofit');
      if (corpus.contains('grpc')) technologies.add('gRPC');
      if (corpus.contains('firebase')) technologies.add('Firebase');
      if (corpus.contains('androidx.compose')) technologies.add('Jetpack Compose');
      if (corpus.contains('flutter')) technologies.add('Flutter');
      if (corpus.contains('reactnative') || corpus.contains('com.facebook.react')) {
        technologies.add('React Native');
      }
      if (corpus.contains('unityplayer') || corpus.contains('com.unity3d')) {
        technologies.add('Unity');
      }
      if (corpus.contains('android.webkit') || corpus.contains('webview')) {
        technologies.add('WebView');
      }
      if (corpus.contains('kotlin.jvm')) technologies.add('Kotlin');
    }

    signals.add('سلاسل DEX المقروءة: $totalDexStrings');
    signals.add('تعريفات الأصناف في DEX: $totalDexClasses');
    if (technologies.isNotEmpty) {
      final sorted = technologies.toList()..sort();
      signals.add('مؤشرات تقنيات: $sorted');
    }

    return ApkInspection(
      entryCount: files.length,
      dexFiles: List.unmodifiable(dexEntries.map((entry) => entry.name)),
      resources: resources,
      assets: assets,
      nativeLibraries: nativeLibraries,
      hasManifest: hasManifest,
      signals: List.unmodifiable(signals.toList()..sort()),
      technologies: List.unmodifiable(technologies.toList()..sort()),
    );
  }
}
