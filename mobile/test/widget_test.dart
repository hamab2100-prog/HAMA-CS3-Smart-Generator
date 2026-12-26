import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/main.dart';

void main() {
  testWidgets('upload page is independent from analysis and download pages', (tester) async {
    await tester.pumpWidget(const HamaApp());
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.text('HAMA CS3'), findsOneWidget);
    expect(find.text('رفع تطبيق APK'), findsOneWidget);
    expect(find.text('بدء التحليل والتحويل'), findsOneWidget);
    expect(find.text('نتائج التحليل'), findsNothing);
    expect(find.text('التحميل'), findsNothing);
  });

  testWidgets('analysis page runs a synthetic APK scan and shows separate progress bars',
      (tester) async {
    // Minimal structurally valid DEX fixture containing one string_id ("movie").
    final dex = Uint8List(123);
    dex.setRange(0, 8, [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0]);
    final dexView = ByteData.sublistView(dex);
    dexView.setUint32(32, dex.length, Endian.little);
    dexView.setUint32(56, 1, Endian.little);
    dexView.setUint32(60, 112, Endian.little);
    dexView.setUint32(112, 116, Endian.little);
    dex.setRange(116, 123, [5, 0x6d, 0x6f, 0x76, 0x69, 0x65, 0]);
    final archive = Archive()
      ..addFile(ArchiveFile('AndroidManifest.xml', 4, <int>[1, 2, 3, 4]))
      ..addFile(ArchiveFile('classes.dex', dex.length, dex));
    final bytes = Uint8List.fromList(ZipEncoder().encode(archive));
    await tester.pumpWidget(MaterialApp(
      home: AnalysisPage(file: PlatformFile(name: 'synthetic.apk', size: bytes.length, bytes: bytes)),
    ));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pumpAndSettle();
    expect(find.text('تقدم التحليل'), findsOneWidget);
    expect(find.text('تقدم تجهيز الحزمة'), findsOneWidget);
    expect(find.text('نتائج الفحص البنيوي'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('الانتقال إلى صفحة التحميل'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('الانتقال إلى صفحة التحميل'), findsOneWidget);
  });
}
