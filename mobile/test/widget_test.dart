import 'package:flutter/material.dart' show Scrollable;
import 'package:flutter_test/flutter_test.dart';
import 'package:hama_cs3_smart_generator/main.dart';

void main() {
  testWidgets('home screen exposes the separate APK actions and results section',
      (tester) async {
    await tester.pumpWidget(const HamaApp());

    expect(find.text('HAMA CS3'), findsOneWidget);
    expect(find.text('رفع تطبيق APK'), findsOneWidget);
    expect(find.text('بدء تحليل التطبيق'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('نتائج التحليل'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('نتائج التحليل'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('تجهيز مشروع الإضافة CS3'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('تجهيز مشروع الإضافة CS3'), findsOneWidget);
  });
}
