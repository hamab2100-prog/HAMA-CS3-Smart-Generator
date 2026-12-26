import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/apk_analysis_engine.dart';

Uint8List _validDex(String value) {
  final encoded = value.codeUnits;
  final bytes = Uint8List(117 + encoded.length + 1);
  bytes.setRange(0, 8, [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0]);
  final view = ByteData.sublistView(bytes);
  view.setUint32(32, bytes.length, Endian.little);
  view.setUint32(56, 1, Endian.little);
  view.setUint32(60, 112, Endian.little);
  view.setUint32(112, 116, Endian.little);
  bytes[116] = encoded.length;
  bytes.setRange(117, 117 + encoded.length, encoded);
  bytes[bytes.length - 1] = 0;
  return bytes;
}

void main() {
  test('inspects APK inventory and detects technology/content leads', () {
    final dex = _validDex('movie okhttp kotlin.jvm');
    final archive = Archive()
      ..addFile(ArchiveFile('AndroidManifest.xml', 2, [1, 2]))
      ..addFile(ArchiveFile('classes.dex', dex.length, dex))
      ..addFile(ArchiveFile('res/layout/main.xml', 1, [0]))
      ..addFile(ArchiveFile('assets/config.json', 1, [0]));
    final bytes = Uint8List.fromList(ZipEncoder().encode(archive));
    final result = ApkAnalysisEngine.inspect(bytes);
    expect(result.hasManifest, isTrue);
    expect(result.manifestDecoded, isFalse);
    expect(result.dexFiles, ['classes.dex']);
    expect(result.resources, 1);
    expect(result.assets, 1);
    expect(result.signals, contains('مؤشرات أقسام أفلام'));
    expect(result.technologies, containsAll(['OkHttp', 'Kotlin']));
  });

  test('supports multidex APKs', () {
    final first = _validDex('movie');
    final second = _validDex('search');
    final archive = Archive()
      ..addFile(ArchiveFile('classes.dex', first.length, first))
      ..addFile(ArchiveFile('classes2.dex', second.length, second));
    final result = ApkAnalysisEngine.inspect(
      Uint8List.fromList(ZipEncoder().encode(archive)),
    );
    expect(result.dexFiles, ['classes.dex', 'classes2.dex']);
    expect(result.signals, contains('مؤشرات وظيفة البحث'));
  });
  test('recognizes Cloudstream Plugin and MainAPI class hierarchy and hooks', () {
    final dex = DexStaticEvidence(
      stringCount: 0,
      classCount: 2,
      strings: const [],
      dexFiles: const ['classes.dex'],
      classDescriptors: const [
        'Lorg/example/PluginEntry;',
        'Lorg/example/Provider;',
      ],
      superDescriptors: const [
        'Lcom/lagradost/cloudstream3/plugins/Plugin;',
        'Lcom/lagradost/cloudstream3/MainAPI;',
      ],
      methodSymbols: const [
        'Lcom/lagradost/cloudstream3/plugins/Plugin;->registerMainAPI',
      ],
      declaredMethodSymbols: const [
        'Lorg/example/PluginEntry;->load',
        'Lorg/example/Provider;->search',
        'Lorg/example/Provider;->loadLinks',
      ],
    );
    final profile = CloudstreamStructureEngine.inspect(dex);
    expect(profile.pluginEntryClasses, ['Lorg/example/PluginEntry;']);
    expect(profile.providerClasses, ['Lorg/example/Provider;']);
    expect(profile.providerHooks['Lorg/example/Provider;'],
        containsAll(['search', 'loadLinks']));
    expect(profile.registrationReferences, hasLength(1));
  });
}
}
