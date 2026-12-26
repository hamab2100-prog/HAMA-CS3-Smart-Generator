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
    final archive = Archive()
      ..addFile(ArchiveFile('AndroidManifest.xml', 4, <int>[1, 2, 3, 4]))
      ..addFile(ArchiveFile('classes.dex', 7, <int>[109, 111, 118, 105, 101, 115, 0]));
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
