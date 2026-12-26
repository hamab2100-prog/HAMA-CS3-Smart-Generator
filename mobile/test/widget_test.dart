import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/main.dart';

void main() {
  testWidgets('upload page shows backend connection and APK selection', (tester) async {
    await tester.pumpWidget(const HamaApp());
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();
    expect(find.text('HAMA CS3'), findsOneWidget);
    expect(find.text('عنوان الخدمة HTTPS'), findsOneWidget);
    expect(find.text('رمز الوصول Bearer Token'), findsOneWidget);
    expect(find.text('رفع تطبيق APK'), findsOneWidget);
    await tester.scrollUntilVisible(find.text('رفع وبدء التحليل الفعلي'), 250,
      scrollable: find.byType(Scrollable).first);
    expect(find.text('رفع وبدء التحليل الفعلي'), findsOneWidget);
    expect(find.text('نتائج التحليل'), findsNothing);
    expect(find.text('التحميل'), findsNothing);
  });

  testWidgets('analysis page displays real server job stages and does not invent local results',
      (tester) async {
    final bytes = Uint8List.fromList(List<int>.generate(32, (i) => i));
    await tester.pumpWidget(MaterialApp(
      home: AnalysisPage(
        file: PlatformFile(name: 'synthetic.apk', size: bytes.length, bytes: bytes),
        apiBase: 'http://127.0.0.1:1',
        accessToken: 'test-token',
      ),
    ));
    await tester.pump();
    expect(find.text('تقدم التحليل الخلفي'), findsOneWidget);
    expect(find.text('تقدم تجهيز المشروع'), findsOneWidget);
    await tester.pump(const Duration(seconds: 1));
    expect(find.textContaining('تعذر إكمال المهمة'), findsOneWidget);
    expect(find.text('نتائج محرك التحليل الخلفي'), findsNothing);
  });
}
